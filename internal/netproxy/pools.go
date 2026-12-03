package netproxy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yetone/magpie/internal/settings"
)

const (
	maxPoolAttempts            = 8
	maxRelayPathBytes          = 16 << 10
	maxPoolResponseHeaderBytes = 1 << 20
	poolDialTimeout            = 20 * time.Second
	poolHeaderTimeout          = 5 * time.Minute
	poolFailureConfig          = "configuration"
	poolFailureTransport       = "transport"
	poolFailureUnsupported     = "unsupported"
	poolFailureExhausted       = "pool_exhausted"
)

func poolError(kind string, safe bool) *PoolError {
	return &PoolError{Kind: kind, SafeToRetry: safe}
}

func poolExhaustedError(safe bool) *PoolError {
	return &PoolError{Kind: poolFailureExhausted, SafeToRetry: safe, Exhausted: true}
}

func poolPolicyOf(ctx context.Context) poolPolicy {
	if ctx == nil {
		return poolPolicy{}
	}
	p, _ := ctx.Value(poolsKey{}).(poolPolicy)
	return p
}

type groupCandidate struct {
	groupID string
	member  settings.ProxyPoolMember
	leaf    settings.ProxyPool
}

func poolProxyForRequest(req *http.Request) (*url.URL, bool, error) {
	p := poolPolicyOf(req.Context())
	pools, err := settings.ProxyPoolsStrict()
	if err != nil {
		return nil, true, poolError(poolFailureConfig, false)
	}
	byID := make(map[string]settings.ProxyPool, len(pools))
	for _, pool := range pools {
		byID[pool.ID] = pool
	}
	for _, c := range expandPoolCandidates(p, byID, req) {
		pool := c.leaf
		if pool.Kind != "http" {
			return nil, true, poolError(poolFailureUnsupported, false)
		}
		proxy, err := Parse(pool.Endpoint)
		if err != nil {
			return nil, true, poolError(poolFailureConfig, true)
		}
		return proxy, true, nil
	}
	if p.binding.AllowLegacyFallback {
		return nil, false, nil
	}
	return nil, true, poolExhaustedError(true)
}

func expandPoolCandidates(policy poolPolicy, byID map[string]settings.ProxyPool, req *http.Request) []groupCandidate {
	var out []groupCandidate
	host := ""
	if req != nil && req.URL != nil {
		host = req.URL.Hostname()
	}
	for _, id := range policy.binding.PoolIDs {
		p, ok := byID[id]
		if !ok || !p.Enabled {
			continue
		}
		if p.Kind == settings.PoolKindGroup {
			ordered := selectGroupOrder(p, byID, req, policy)
			for _, c := range ordered {
				if policy.binding.AllowLegacyFallback && poolNoProxy(host, c.leaf.NoProxy) {
					continue
				}
				out = append(out, c)
			}
			continue
		}
		if !poolUsable(p) || LeafHealthOf(p.ID).Status == PoolHealthDead {
			continue
		}
		if policy.binding.AllowLegacyFallback && poolNoProxy(host, p.NoProxy) {
			continue
		}
		out = append(out, groupCandidate{
			member: settings.ProxyPoolMember{ID: p.ID, PoolID: p.ID, Enabled: true, Weight: 1},
			leaf:   p,
		})
	}
	return out
}

func selectGroupOrder(group settings.ProxyPool, byID map[string]settings.ProxyPool, req *http.Request, policy poolPolicy) []groupCandidate {
	var eligible []groupCandidate
	for _, m := range group.Members {
		if !m.Enabled {
			continue
		}
		leaf, ok := byID[m.PoolID]
		if !ok || !leaf.Enabled || !poolUsable(leaf) {
			continue
		}
		if LeafHealthOf(leaf.ID).Status == PoolHealthDead {
			continue
		}
		eligible = append(eligible, groupCandidate{groupID: group.ID, member: m, leaf: leaf})
	}
	if len(eligible) <= 1 {
		return eligible
	}
	switch settings.EffectiveStrategy(group) {
	case "random":
		return shuffleCandidates(eligible)
	case "least-used":
		sort.SliceStable(eligible, func(i, j int) bool {
			return MemberStatsOf(group.ID, eligible[i].member.ID).Attempts < MemberStatsOf(group.ID, eligible[j].member.ID).Attempts
		})
		return eligible
	case "weighted":
		return weightedOrder(eligible)
	case "sticky":
		now := time.Now()
		if pinnedID, ok := getStickyMember(group.ID, policy.upstreamKeyID, now); ok {
			for i, c := range eligible {
				if c.member.ID == pinnedID {
					if i > 0 {
						out := make([]groupCandidate, 0, len(eligible))
						out = append(out, c)
						out = append(out, eligible[:i]...)
						out = append(out, eligible[i+1:]...)
						return out
					}
					return eligible
				}
			}
		}
		ordered := roundRobinOrder(group.ID, eligible)
		setStickyMember(group.ID, policy.upstreamKeyID, ordered[0].member.ID, settings.EffectiveStickyWindow(group), now)
		return ordered
	case "latency":
		sort.SliceStable(eligible, func(i, j int) bool {
			hi := LeafHealthOf(eligible[i].leaf.ID)
			hj := LeafHealthOf(eligible[j].leaf.ID)
			iKnown := hi.Status == PoolHealthHealthy
			jKnown := hj.Status == PoolHealthHealthy
			if iKnown != jKnown {
				return iKnown
			}
			if iKnown && hi.LatencyMS != hj.LatencyMS {
				return hi.LatencyMS < hj.LatencyMS
			}
			return false
		})
		return eligible
	case "session":
		if sid := sessionHeaderValue(req); sid != "" {
			sort.SliceStable(eligible, func(i, j int) bool {
				return rendezvousScore(sid, eligible[i].member.ID) > rendezvousScore(sid, eligible[j].member.ID)
			})
			return eligible
		}
		return roundRobinOrder(group.ID, eligible)
	default:
		return roundRobinOrder(group.ID, eligible)
	}
}

func roundRobinOrder(groupID string, eligible []groupCandidate) []groupCandidate {
	start := int(nextRRCursor(groupID) % uint64(len(eligible)))
	out := make([]groupCandidate, 0, len(eligible))
	out = append(out, eligible[start:]...)
	out = append(out, eligible[:start]...)
	return out
}

func shuffleCandidates(in []groupCandidate) []groupCandidate {
	out := append([]groupCandidate(nil), in...)
	for i := len(out) - 1; i > 0; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			break
		}
		j := int(n.Int64())
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func weightedOrder(in []groupCandidate) []groupCandidate {
	rem := append([]groupCandidate(nil), in...)
	out := make([]groupCandidate, 0, len(in))
	for len(rem) > 0 {
		total := 0
		for _, c := range rem {
			total += settings.EffectiveMemberWeight(c.member)
		}
		pick := 0
		if total > 0 {
			n, err := rand.Int(rand.Reader, big.NewInt(int64(total)))
			if err == nil {
				target := int(n.Int64())
				acc := 0
				for i, c := range rem {
					acc += settings.EffectiveMemberWeight(c.member)
					if target < acc {
						pick = i
						break
					}
				}
			}
		}
		out = append(out, rem[pick])
		rem = append(rem[:pick], rem[pick+1:]...)
	}
	return out
}

func sessionHeaderValue(req *http.Request) string {
	if req == nil {
		return ""
	}
	for _, h := range []string{"X-Magpie-Proxy-Session", "x-session-id", "session_id", "conversation_id", "x-conversation-id"} {
		if v := strings.TrimSpace(req.Header.Get(h)); v != "" {
			return v
		}
	}
	return ""
}

func rendezvousScore(sessionID, memberID string) uint64 {
	sum := sha256.Sum256([]byte(sessionID + "\x00" + memberID))
	return binary.BigEndian.Uint64(sum[:8])
}

type poolBodyWatcher struct {
	io.ReadCloser
	groupID  string
	memberID string
	leafID   string
	once     sync.Once
	failed   bool
}

func (w *poolBodyWatcher) finish(ok bool) {
	w.once.Do(func() {
		releasePoolSlot(w.leafID)
		recordAttemptFinish(w.groupID, w.memberID, ok)
	})
}

func (w *poolBodyWatcher) Read(p []byte) (int, error) {
	n, err := w.ReadCloser.Read(p)
	if err == io.EOF {
		w.finish(!w.failed)
		return n, err
	}
	if err != nil {
		w.failed = true
		w.finish(false)
	}
	return n, err
}

func (w *poolBodyWatcher) Close() error {
	err := w.ReadCloser.Close()
	w.finish(!w.failed && err == nil)
	return err
}

func cloneAttemptRequest(req *http.Request, replay bool) (*http.Request, error) {
	if !replay || req.Body == nil || req.Body == http.NoBody || req.GetBody == nil {
		return req, nil
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	clone := req.Clone(req.Context())
	clone.Body = body
	return clone, nil
}

func poolRoute(req *http.Request, d *dispatch) (*http.Response, bool, error) {
	policy := poolPolicyOf(req.Context())
	if len(policy.binding.PoolIDs) == 0 {
		return nil, false, nil
	}
	if req.URL == nil || req.URL.Hostname() == "" {
		return nil, true, poolError(poolFailureUnsupported, false)
	}
	pools, err := settings.ProxyPoolsStrict()
	if err != nil {
		return nil, true, poolError(poolFailureConfig, false)
	}
	byID := make(map[string]settings.ProxyPool, len(pools))
	for _, p := range pools {
		byID[p.ID] = p
	}
	eligible := expandPoolCandidates(policy, byID, req)
	if len(eligible) == 0 {
		if policy.binding.AllowLegacyFallback {
			return nil, false, nil
		}
		return nil, true, poolExhaustedError(true)
	}

	globalAttempts := 0
	allSaturated := true
	var lastErr error
	var lastLeaf settings.ProxyPool

	for idx, cand := range eligible {
		p := cand.leaf
		if p.Kind != "http" && (poolHasUnsupportedRelayTLS(req, d.base) || HTTP1 != nil && HTTP1(req.URL) || http1Asked(req) || overHTTP1(req.Context())) {
			return nil, true, poolError(poolFailureUnsupported, false)
		}
		if req.Context().Err() != nil {
			return nil, true, req.Context().Err()
		}
		if !tryAcquirePoolSlot(p.ID, settings.EffectiveMaxConcurrent(p)) {
			continue
		}
		allSaturated = false
		maxPerEndpoint := 1 + settings.EffectiveMaxRetries(p)
		for retry := 0; retry < maxPerEndpoint && globalAttempts < maxPoolAttempts; retry++ {
			if retry > 0 && !tryAcquirePoolSlot(p.ID, settings.EffectiveMaxConcurrent(p)) {
				break
			}
			globalAttempts++
			attempt, bodyErr := cloneAttemptRequest(req, idx > 0 || retry > 0)
			if bodyErr != nil {
				releasePoolSlot(p.ID)
				return nil, true, poolError(poolFailureTransport, false)
			}
			timeout := settings.EffectiveTimeout(p)
			ctx, cancel := context.WithTimeout(attempt.Context(), timeout)
			attempt = attempt.WithContext(ctx)

			start := time.Now()
			recordAttemptStart(cand.groupID, cand.member.ID)
			meter := metered(attempt)
			trafficStart(p.ID, attempt)
			response, err := sendPool(attempt, p, d)
			latency := time.Since(start)
			if err == nil {
				recordAttemptLatency(cand.groupID, cand.member.ID, latency)
				if response.Body == nil || response.Body == http.NoBody {
					cancel()
					releasePoolSlot(p.ID)
					recordAttemptFinish(cand.groupID, cand.member.ID, true)
					if meter {
						trafficNoBody(p.ID)
					}
					return response, true, nil
				}
				origBody := response.Body
				if meter {
					origBody = meterBody(p.ID, origBody)
				}
				response.Body = &poolBodyWatcher{
					ReadCloser: &cancelOnCloseBody{ReadCloser: origBody, cancel: cancel},
					groupID:    cand.groupID,
					memberID:   cand.member.ID,
					leafID:     p.ID,
				}
				return response, true, nil
			}
			cancel()
			releasePoolSlot(p.ID)
			recordAttemptResult(cand.groupID, cand.member.ID, latency, false)
			if meter {
				trafficSendFailed(p.ID)
			}
			lastErr = err
			lastLeaf = p
			if poolPreEgress(err) {
				MarkLeafDead(p.ID, err.Error())
			}
			if !poolPreEgress(err) || !requestReplayable(req) {
				return nil, true, poolError(poolFailureTransport, p.Kind == "http" && poolPreEgress(err))
			}
		}
		if globalAttempts >= maxPoolAttempts {
			break
		}
	}

	if policy.binding.AllowLegacyFallback {
		fallback, bodyErr := cloneAttemptRequest(req, true)
		if bodyErr != nil {
			return nil, true, poolError(poolFailureTransport, false)
		}
		fallback = fallback.WithContext(WithPools(fallback.Context(), settings.PoolBinding{}))
		res, fallbackErr := d.meteredLegacy(fallback)
		if fallbackErr == nil {
			return res, true, nil
		}
		return nil, true, poolError(poolFailureTransport, poolPreEgress(fallbackErr))
	}
	if allSaturated {
		return nil, true, poolExhaustedError(false)
	}
	return nil, true, poolError(poolFailureTransport, lastErr != nil && lastLeaf.Kind == "http" && poolPreEgress(lastErr))
}

type cancelOnCloseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnCloseBody) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

func poolUsable(p settings.ProxyPool) bool {
	switch p.Kind {
	case "http":
		if !settings.IsProxyRef(p.Endpoint) {
			return false
		}
		_, ok := settings.ResolveProxy(p.Endpoint)
		return ok
	case "cloudflare", "vercel":
		return strings.TrimSpace(p.Token) != ""
	case "deno", "netlify":
		return strings.TrimSpace(p.Token) != "" && len(p.AllowedOrigins) > 0
	default:
		return false
	}
}

func poolNoProxy(host, rules string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, entry := range strings.Split(rules, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "<local>" && !strings.Contains(host, ".") && net.ParseIP(host) == nil {
			return true
		}
		if entry == "*" {
			return true
		}
		if h, _, err := net.SplitHostPort(entry); err == nil {
			entry = h
		}
		entry = strings.TrimPrefix(strings.TrimPrefix(entry, "*"), ".")
		if entry != "" && (host == entry || strings.HasSuffix(host, "."+entry)) {
			return true
		}
	}
	return false
}

func poolHasUnsupportedRelayTLS(req *http.Request, base *http.Transport) bool {
	if req.Method == http.MethodConnect || req.Header.Get("Upgrade") != "" || strings.EqualFold(req.Header.Get("Connection"), "upgrade") {
		return true
	}
	if clientRoute(req) != "" || uncheckedHost(req) != "" {
		return true
	}
	if len(resolveOf(req.Context())) > 0 {
		return true
	}
	if relayHasCustomTLS(base.TLSClientConfig) {
		return true
	}
	return false
}

// CalmHTTP2 configures the shared vendor transport with only the ordinary
// h2/http1 ALPN list. That transport machinery is compatible with a relay;
// provider identity and verification overrides are not, because TLS then
// terminates at the relay rather than the provider.
func relayHasCustomTLS(c *tls.Config) bool {
	if c == nil {
		return false
	}
	if len(c.NextProtos) > 0 && !(len(c.NextProtos) == 2 && c.NextProtos[0] == "h2" && c.NextProtos[1] == "http/1.1") {
		return true
	}
	return c.ServerName != "" || c.InsecureSkipVerify || c.RootCAs != nil ||
		len(c.Certificates) > 0 || c.GetClientCertificate != nil ||
		c.VerifyPeerCertificate != nil || c.VerifyConnection != nil ||
		c.MinVersion != 0 || c.MaxVersion != 0 || len(c.CipherSuites) > 0 ||
		len(c.CurvePreferences) > 0 || c.Renegotiation != 0 || c.KeyLogWriter != nil ||
		c.SessionTicketsDisabled || c.ClientSessionCache != nil ||
		len(c.EncryptedClientHelloConfigList) > 0 || c.EncryptedClientHelloRejectionVerify != nil
}

func requestReplayable(req *http.Request) bool {
	return req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
}

// poolPreEgress recognizes only transport failures with no HTTP request sent.
func poolPreEgress(err error) bool {
	for cur := err; cur != nil; cur = errors.Unwrap(cur) {
		if op, ok := cur.(*net.OpError); ok {
			if op.Op == "dial" {
				return true
			}
			if op.Op == "proxyconnect" {
				continue
			}
			return false
		}
	}
	return false
}

func sendPool(req *http.Request, pool settings.ProxyPool, d *dispatch) (*http.Response, error) {
	switch pool.Kind {
	case "http":
		return d.sendForwardPool(req, pool)
	case "cloudflare", "deno", "netlify", "vercel":
		return sendRelay(req, pool, d)
	default:
		return nil, fmt.Errorf("unsupported proxy pool")
	}
}

func (d *dispatch) sendForwardPool(req *http.Request, pool settings.ProxyPool) (*http.Response, error) {
	proxy, err := Parse(pool.Endpoint)
	if err != nil {
		return nil, err
	}
	broken := h2BrokenFor(req)
	h1 := HTTP1 != nil && HTTP1(req.URL) || http1Asked(req) || overHTTP1(req.Context()) || broken
	unchecked, client := uncheckedHost(req), clientRoute(req)
	proxyHash := sha256.Sum256([]byte(proxy.String()))
	key := strings.Join([]string{pool.ID, pool.Endpoint, hex.EncodeToString(proxyHash[:8]), fmt.Sprint(h1), fmt.Sprint(broken), unchecked, client}, "\x00")
	d.mu.Lock()
	t := d.pools[key]
	if t == nil {
		t = d.base.Clone()
		boundPoolTransport(t)
		t.Proxy = func(*http.Request) (*url.URL, error) {
			return proxy, nil
		}
		if h1 {
			http1Only(t)
		}
		if broken {
			wholeRecords(t)
		}
		if unchecked != "" {
			uncheckTLS(t)
		}
		if client != "" {
			clientTLS(t, client)
		}
		if len(d.pools) >= 32 {
			for k, old := range d.pools {
				old.CloseIdleConnections()
				delete(d.pools, k)
			}
		}
		d.pools[key] = t
		if !d.registered {
			d.registerPoolDispatch()
		}
	}
	d.mu.Unlock()
	response, err := v4Retry(t, req)
	if err != nil {
		if recordError(err) {
			markH2Broken(req)
		}
		return response, err
	}
	if !h1 && response.ProtoMajor == 2 && response.Body != nil && response.Body != http.NoBody {
		response.Body = h2Watch{ReadCloser: response.Body, req: req}
	}
	return response, nil
}

func (d *dispatch) relayTransport(pool settings.ProxyPool) *http.Transport {
	key := pool.ID + "\x00" + pool.Endpoint
	d.mu.Lock()
	defer d.mu.Unlock()
	if t := d.relays[key]; t != nil {
		return t
	}
	t := d.base.Clone()
	boundPoolTransport(t)
	t.Proxy = nil
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if len(d.relays) >= 32 {
		for k, old := range d.relays {
			old.CloseIdleConnections()
			delete(d.relays, k)
		}
	}
	d.relays[key] = t
	if !d.registered {
		d.registerPoolDispatch()
	}
	return t
}

func boundPoolTransport(t *http.Transport) {
	dial := t.DialContext
	if dial == nil {
		d := &net.Dialer{}
		dial = d.DialContext
	}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, poolDialTimeout)
		defer cancel()
		return dial(ctx, network, addr)
	}
	if t.ResponseHeaderTimeout == 0 || t.ResponseHeaderTimeout > poolHeaderTimeout {
		t.ResponseHeaderTimeout = poolHeaderTimeout
	}
	if t.TLSHandshakeTimeout == 0 || t.TLSHandshakeTimeout > poolDialTimeout {
		t.TLSHandshakeTimeout = poolDialTimeout
	}
	if t.MaxResponseHeaderBytes == 0 || t.MaxResponseHeaderBytes > maxPoolResponseHeaderBytes {
		t.MaxResponseHeaderBytes = maxPoolResponseHeaderBytes
	}
}

// registerPoolDispatch is called with d.mu held.
func (d *dispatch) registerPoolDispatch() {
	dispatchPoolMu.Lock()
	dispatchPools[d] = true
	dispatchPoolMu.Unlock()
	d.registered = true
}

func sendRelay(req *http.Request, pool settings.ProxyPool, d *dispatch) (*http.Response, error) {
	r, _, err := prepareRelayRequest(req, pool)
	if err != nil {
		return nil, err
	}
	t := d.relayTransport(pool)
	response, err := t.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	stripRelayHeaders(response.Header)
	return response, nil
}

func prepareRelayRequest(req *http.Request, pool settings.ProxyPool) (*http.Request, string, error) {
	origin, err := canonicalOrigin(req.URL)
	requireOriginList := len(pool.AllowedOrigins) > 0 || (pool.Kind != "cloudflare" && pool.Kind != "vercel")
	if err != nil || !relayOriginSafe(req.URL) || (requireOriginList && !originAllowed(origin, pool.AllowedOrigins)) {
		return nil, "", fmt.Errorf("origin not allowed")
	}
	endpoint, err := url.Parse(pool.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" {
		return nil, "", fmt.Errorf("invalid relay endpoint")
	}
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	if req.URL.RawQuery != "" {
		path += "?" + req.URL.RawQuery
	}
	if len(path) > maxRelayPathBytes {
		return nil, "", fmt.Errorf("relay path exceeds limit")
	}
	u := *endpoint
	r := req.Clone(req.Context())
	r.URL, r.Host = &u, ""
	r.Header = req.Header.Clone()
	stripRelayHeaders(r.Header)
	r.Header.Set("x-relay-target", origin)
	r.Header.Set("x-relay-path", path)
	if pool.Kind == "cloudflare" || pool.Kind == "vercel" {
		r.Header.Set("x-relay-auth", pool.Token)
	} else {
		r.Header.Set("X-Magpie-Relay-Token", pool.Token)
	}
	// Cloudflare's workers.dev edge rejects the Go transport's implicit
	// "Go-http-client" signature (1010). Match the relay health probe when
	// there is no caller-supplied User-Agent; preserve explicit client IDs.
	if r.Header.Get("User-Agent") == "" {
		r.Header.Set("User-Agent", "Magpie-ProxyPool/1")
	}
	return r, origin, nil
}

func relayOriginSafe(u *url.URL) bool {
	if u == nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil && (!ip.IsGlobalUnicast() || ip.IsPrivate()) {
		return false
	}
	return true
}

func canonicalOrigin(u *url.URL) (string, error) {
	if u == nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil {
		return "", fmt.Errorf("invalid origin")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	port := u.Port()
	if port != "" && port != "443" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return "https://" + host, nil
}

func originAllowed(origin string, allowed []string) bool {
	for _, candidate := range allowed {
		u, err := url.Parse(candidate)
		if err != nil {
			continue
		}
		canonical, err := canonicalOrigin(u)
		if err == nil && canonical == origin && (u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.Fragment == "" {
			return true
		}
	}
	return false
}

func stripRelayHeaders(h http.Header) {
	for key := range h {
		lower := strings.ToLower(key)
		if strings.HasPrefix(lower, "x-relay-") || strings.HasPrefix(lower, "x-magpie-relay-") {
			h.Del(key)
			delete(h, key)
		}
	}
	connectionHeaders := h.Values("Connection")
	for _, line := range connectionHeaders {
		for _, key := range strings.Split(line, ",") {
			if trimmed := strings.TrimSpace(key); trimmed != "" {
				h.Del(trimmed)
			}
		}
	}
	for _, key := range []string{"X-Magpie-Relay-Token", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP", "X-Original-URL", "X-Rewrite-URL", "Via", "CDN-Loop", "True-Client-IP", "Proxy-Authorization", "Proxy-Authenticate", "Connection", "Keep-Alive", "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(key)
	}
}
