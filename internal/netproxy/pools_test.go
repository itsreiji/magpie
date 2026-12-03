package netproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/settings"
)

func TestRelayPoolAllowsDefaultHTTP2TLSConfiguration(t *testing.T) {
	base := &http.Transport{TLSClientConfig: &tls.Config{NextProtos: []string{"h2", "http/1.1"}}}
	req := httptest.NewRequest(http.MethodPost, "https://api.packet.ai/v1/chat/completions", nil)
	if poolHasUnsupportedRelayTLS(req, base) {
		t.Fatal("standard HTTP/2 ALPN config was treated as a custom TLS identity")
	}
	base.TLSClientConfig.RootCAs = x509.NewCertPool()
	if !poolHasUnsupportedRelayTLS(req, base) {
		t.Fatal("custom CA override must remain unsupported for hosted relay")
	}
}

func TestRelayRequestUsesProxyPoolUserAgentOnlyWhenCallerHasNone(t *testing.T) {
	pool := settings.ProxyPool{ID: "pool", Kind: "cloudflare", Endpoint: "https://relay.example.workers.dev", Token: "relay-token", AllowedOrigins: []string{"https://api.packet.ai"}}
	without := httptest.NewRequest(http.MethodPost, "https://api.packet.ai/v1/chat/completions", strings.NewReader("{}"))
	prepared, _, err := prepareRelayRequest(without, pool)
	if err != nil {
		t.Fatal(err)
	}
	if got := prepared.Header.Get("User-Agent"); got != "Magpie-ProxyPool/1" {
		t.Fatalf("default relay User-Agent = %q", got)
	}
	with := httptest.NewRequest(http.MethodPost, "https://api.packet.ai/v1/chat/completions", strings.NewReader("{}"))
	with.Header.Set("User-Agent", "PacketClient/2")
	prepared, _, err = prepareRelayRequest(with, pool)
	if err != nil {
		t.Fatal(err)
	}
	if got := prepared.Header.Get("User-Agent"); got != "PacketClient/2" {
		t.Fatalf("caller User-Agent = %q", got)
	}
	if got := prepared.Header.Get("x-relay-auth"); got != "relay-token" {
		t.Fatalf("cloudflare x-relay-auth = %q, want relay-token", got)
	}
	if got := prepared.Header.Get("X-Magpie-Relay-Token"); got != "" {
		t.Fatalf("cloudflare unexpectedly sent X-Magpie-Relay-Token: %q", got)
	}
}

func TestOmniRouteCloudflareAndVercelAllowEmptyAllowedOrigins(t *testing.T) {
	for _, kind := range []string{"cloudflare", "vercel"} {
		pool := settings.ProxyPool{ID: "om_" + kind, Kind: kind, Endpoint: "https://relay.example.test", Token: "omni-secret-token-12345678901234567890"}
		if !poolUsable(pool) {
			t.Fatalf("%s pool without AllowedOrigins should be usable", kind)
		}
		req := httptest.NewRequest(http.MethodPost, "https://api.openai.com/v1/chat/completions", strings.NewReader("{}"))
		prepared, _, err := prepareRelayRequest(req, pool)
		if err != nil {
			t.Fatalf("%s prepareRelayRequest failed: %v", kind, err)
		}
		if prepared.Header.Get("x-relay-auth") != pool.Token {
			t.Fatalf("%s missing x-relay-auth", kind)
		}
	}
}

func TestWithPoolsReplacesAndClearsPolicy(t *testing.T) {
	ctx := WithPools(context.Background(), settings.PoolBinding{PoolIDs: []string{"first", "second"}})
	if !HasPools(ctx) {
		t.Fatal("pool binding was not retained")
	}
	inner := With(ctx, "direct")
	if HasPools(inner) {
		t.Fatal("With inherited the outer pool binding")
	}
	cleared := WithPools(ctx, settings.PoolBinding{})
	if HasPools(cleared) {
		t.Fatal("empty pool binding did not clear the policy")
	}
	if WithPools(cleared, settings.PoolBinding{}) != cleared {
		t.Fatal("clearing an already-clear policy replaced the context")
	}
	if WithPools(context.Background(), settings.PoolBinding{}) != context.Background() {
		t.Fatal("clearing an already-clear policy replaced the context")
	}
}

func TestStrictPoolProxiesLoopback(t *testing.T) {
	original, err := settings.LoadChecked()
	if err != nil {
		t.Fatal(err)
	}
	working, err := settings.LoadChecked()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := settings.Save(original); err != nil {
			t.Errorf("restore settings: %v", err)
		}
	})
	var targetCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetCalls.Add(1)
		_, _ = io.WriteString(w, "direct")
	}))
	defer target.Close()
	var proxyCalls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyCalls.Add(1)
		if !strings.HasPrefix(r.RequestURI, target.URL+"/") {
			t.Errorf("proxy received target %q", r.RequestURI)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, "proxied")
	}))
	defer proxy.Close()

	proxyID, poolID := settings.NewProxyID(), settings.NewProxyPoolID()
	working.Proxies = append(working.Proxies, settings.NamedProxy{ID: proxyID, Name: "fixture", URL: proxy.URL})
	working.ProxyPools = append(working.ProxyPools, settings.ProxyPool{
		ID: poolID, Name: "fixture", Kind: "http", Endpoint: settings.ProxyRef(proxyID), NoProxy: "127.0.0.1", Enabled: true,
	})
	if err := settings.Save(working); err != nil {
		t.Fatal(err)
	}

	dispatch := Dispatch(&http.Transport{})
	t.Cleanup(func() {
		ClosePool(poolID)
	})
	req, err := http.NewRequest(http.MethodGet, target.URL+"/path", nil)
	if err != nil {
		t.Fatal(err)
	}
	req = req.WithContext(WithPools(req.Context(), settings.PoolBinding{PoolIDs: []string{poolID}}))
	response, err := dispatch.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusAccepted || string(body) != "proxied" || proxyCalls.Load() != 1 || targetCalls.Load() != 0 {
		t.Fatalf("response=%d %q, proxy calls=%d, direct calls=%d", response.StatusCode, body, proxyCalls.Load(), targetCalls.Load())
	}

	req, err = http.NewRequest(http.MethodGet, target.URL+"/fallback", nil)
	if err != nil {
		t.Fatal(err)
	}
	req = req.WithContext(WithPools(req.Context(), settings.PoolBinding{PoolIDs: []string{poolID}, AllowLegacyFallback: true}))
	response, err = dispatch.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err = io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "direct" || proxyCalls.Load() != 1 || targetCalls.Load() != 1 {
		t.Fatalf("fallback response=%q, proxy calls=%d, direct calls=%d", body, proxyCalls.Load(), targetCalls.Load())
	}
}

func TestPoolNoProxyHasNoImplicitLoopbackBypass(t *testing.T) {
	for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
		if poolNoProxy(host, "") {
			t.Errorf("empty pool noProxy implicitly bypassed %q", host)
		}
	}
	if !poolNoProxy("api.example.test", ".example.test") {
		t.Fatal("explicit domain noProxy rule did not match")
	}
	if poolNoProxy("notexample.test", "example.test") {
		t.Fatal("noProxy matched a partial domain")
	}
}

func TestPoolErrorIsIdentifiableAndSanitized(t *testing.T) {
	err := &PoolError{Kind: poolFailureTransport, SafeToRetry: true}
	var poolErr *PoolError
	if !IsPoolError(err) || !errors.As(err, &poolErr) || !poolErr.SafeToRetry {
		t.Fatal("pool failure was not identifiable")
	}
	if got := err.Error(); got != PoolRetrySafeMarker+": transport" {
		t.Fatalf("unexpected safe error: %q", got)
	}
	if got := (&PoolError{Kind: poolFailureTransport}).Error(); got != PoolRetryStopMarker+": transport" {
		t.Fatalf("unexpected stop error: %q", got)
	}
}

func TestRelayPoolTimeoutCoversResponseBody(t *testing.T) {
	original, err := settings.LoadChecked()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := settings.Save(original); err != nil {
			t.Errorf("restore settings: %v", err)
		}
	})
	bodyStarted := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		close(bodyStarted)
		// Hold the body open until the pool's deadline cancels the request:
		// returning at the same moment as the deadline lets the client read a
		// clean EOF instead of the deadline error.
		<-r.Context().Done()
	}))
	defer server.Close()

	proxyID := settings.NewProxyID()
	pool := settings.ProxyPool{ID: settings.NewProxyPoolID(), Name: "timeout test", Kind: "http", Endpoint: settings.ProxyRef(proxyID), TimeoutMS: 1000}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/stream", nil)
	pool.Enabled = true
	working := original
	working.Proxies = append(working.Proxies, settings.NamedProxy{ID: proxyID, Name: "timeout fixture", URL: server.URL})
	working.ProxyPools = append(working.ProxyPools, pool)
	if err := settings.Save(working); err != nil {
		t.Fatal(err)
	}
	req = req.WithContext(WithPools(req.Context(), settings.PoolBinding{PoolIDs: []string{pool.ID}}))
	d := Dispatch(http.DefaultTransport.(*http.Transport).Clone())
	response, err := d.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	<-bodyStarted

	start := time.Now()
	_, err = io.Copy(io.Discard, response.Body)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("reading timed-out response body error = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("body deadline elapsed in %v, want approximately 1s", elapsed)
	}
}

func TestCanonicalOriginNormalizesDefaultPort(t *testing.T) {
	u, _ := url.Parse("HTTPS://API.EXAMPLE.TEST:443/v1/chat?q=1")
	got, err := canonicalOrigin(u)
	if err != nil || got != "https://api.example.test" {
		t.Fatalf("canonicalOrigin = %q, %v", got, err)
	}
	if !originAllowed(got, []string{"https://api.example.test/"}) {
		t.Fatal("root-slash allowed origin did not match")
	}
}

func TestRelayRejectsLiteralPrivateDestinations(t *testing.T) {
	for _, raw := range []string{"https://localhost/v1", "https://api.local/", "https://127.0.0.1/", "https://[::1]/", "https://10.0.0.8/"} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if relayOriginSafe(u) {
			t.Errorf("relay accepted local destination %q", raw)
		}
	}
	u, err := url.Parse("https://api.example.test/v1")
	if err != nil || !relayOriginSafe(u) {
		t.Fatalf("relay rejected public hostname: %v", err)
	}
}

func TestGroupStrategies(t *testing.T) {
	ResetPoolRuntimeForTest()
	leaves := map[string]settings.ProxyPool{
		"l1": {ID: "l1", Name: "L1", Kind: "cloudflare", Endpoint: "https://l1.example.test", Token: "t1", AllowedOrigins: []string{"https://api.example.test"}, Enabled: true},
		"l2": {ID: "l2", Name: "L2", Kind: "cloudflare", Endpoint: "https://l2.example.test", Token: "t2", AllowedOrigins: []string{"https://api.example.test"}, Enabled: true},
		"l3": {ID: "l3", Name: "L3", Kind: "cloudflare", Endpoint: "https://l3.example.test", Token: "t3", AllowedOrigins: []string{"https://api.example.test"}, Enabled: true},
	}
	members := []settings.ProxyPoolMember{
		{ID: "m1", PoolID: "l1", Enabled: true, Weight: 1},
		{ID: "m2", PoolID: "l2", Enabled: true, Weight: 10},
		{ID: "m3", PoolID: "l3", Enabled: false, Weight: 1},
	}
	req := httptest.NewRequest(http.MethodPost, "https://api.example.test/v1/chat", nil)

	// round-robin
	rr := settings.ProxyPool{ID: "g_rr", Kind: settings.PoolKindGroup, Strategy: "round-robin", Enabled: true, Members: members}
	first := selectGroupOrder(rr, leaves, req, poolPolicy{})
	second := selectGroupOrder(rr, leaves, req, poolPolicy{})
	if len(first) != 2 || first[0].member.ID != "m1" || second[0].member.ID != "m2" {
		t.Fatalf("round-robin order unexpected: first=%v second=%v", first, second)
	}

	// least-used
	recordAttemptStart("g_lu", "m1")
	lu := settings.ProxyPool{ID: "g_lu", Kind: settings.PoolKindGroup, Strategy: "least-used", Enabled: true, Members: members}
	luOrder := selectGroupOrder(lu, leaves, req, poolPolicy{})
	if len(luOrder) != 2 || luOrder[0].member.ID != "m2" {
		t.Fatalf("least-used expected m2 first, got %v", luOrder)
	}

	// latency (l2 healthy 15ms, l1 healthy 80ms)
	RecordLeafProbe("l2", 204, 15*time.Millisecond, nil)
	RecordLeafProbe("l1", 204, 80*time.Millisecond, nil)
	lat := settings.ProxyPool{ID: "g_lat", Kind: settings.PoolKindGroup, Strategy: "latency", Enabled: true, Members: members}
	latOrder := selectGroupOrder(lat, leaves, req, poolPolicy{})
	if len(latOrder) != 2 || latOrder[0].member.ID != "m2" {
		t.Fatalf("latency expected m2 first, got %v", latOrder)
	}

	// sticky (isolated by keyID, rotates when pinned member dies)
	st := settings.ProxyPool{ID: "g_st", Kind: settings.PoolKindGroup, Strategy: "sticky", StickyWindowMinutes: 10, Enabled: true, Members: members}
	stA := selectGroupOrder(st, leaves, req, poolPolicy{upstreamKeyID: "keyA"})
	stA2 := selectGroupOrder(st, leaves, req, poolPolicy{upstreamKeyID: "keyA"})
	if stA[0].member.ID != stA2[0].member.ID {
		t.Fatalf("sticky changed within window: %s vs %s", stA[0].member.ID, stA2[0].member.ID)
	}
	MarkLeafDead(stA[0].leaf.ID, "dial failed")
	stA3 := selectGroupOrder(st, leaves, req, poolPolicy{upstreamKeyID: "keyA"})
	if len(stA3) != 1 || stA3[0].member.ID == stA[0].member.ID {
		t.Fatalf("sticky did not exclude dead member: %+v", stA3)
	}

	// session (header precedence + stable affinity)
	ResetPoolRuntimeForTest()
	sessReq := httptest.NewRequest(http.MethodPost, "https://api.example.test/v1/chat", nil)
	sessReq.Header.Set("X-Magpie-Proxy-Session", "sess-123")
	sess := settings.ProxyPool{ID: "g_sess", Kind: settings.PoolKindGroup, Strategy: "session", Enabled: true, Members: members}
	s1 := selectGroupOrder(sess, leaves, sessReq, poolPolicy{})
	s2 := selectGroupOrder(sess, leaves, sessReq, poolPolicy{})
	if len(s1) != 2 || s1[0].member.ID != s2[0].member.ID {
		t.Fatalf("session affinity unstable: %s vs %s", s1[0].member.ID, s2[0].member.ID)
	}
}

func TestGroupConcurrencyAndPreEgressFailover(t *testing.T) {
	ResetPoolRuntimeForTest()
	original, err := settings.LoadChecked()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = settings.Save(original) })

	var okHits atomic.Int32
	goodProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		okHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer goodProxy.Close()

	// Point l1 at an unreachable local port (pre-egress dial error) and l2 at goodProxy.
	deadProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadProxy.URL
	deadProxy.Close()

	working := original
	working.Proxies = []settings.NamedProxy{
		{ID: "px_dead", Name: "Dead", URL: deadURL},
		{ID: "px_good", Name: "Good", URL: goodProxy.URL},
	}
	zero := 0
	working.ProxyPools = []settings.ProxyPool{
		{ID: "leaf_dead", Name: "DeadLeaf", Kind: "http", Endpoint: "@px_dead", Enabled: true, MaxRetries: &zero},
		{ID: "leaf_good", Name: "GoodLeaf", Kind: "http", Endpoint: "@px_good", Enabled: true, MaxConcurrent: 1},
		{
			ID: "grp_failover", Name: "GroupFailover", Kind: settings.PoolKindGroup, Strategy: "round-robin", Enabled: true,
			Members: []settings.ProxyPoolMember{
				{ID: "m_dead", PoolID: "leaf_dead", Enabled: true, Weight: 1},
				{ID: "m_good", PoolID: "leaf_good", Enabled: true, Weight: 1},
			},
		},
	}
	if err := settings.Save(working); err != nil {
		t.Fatal(err)
	}

	ResetTrafficForTest()
	client := &http.Client{Transport: Dispatch(&http.Transport{})}
	ctx := WithPoolsForKey(context.Background(), settings.PoolBinding{PoolIDs: []string{"grp_failover"}}, "1234567890")
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://api.example.test/v1/models", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("failover request failed: %v", err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	// Traffic is kept per leaf: the dead one got an attempt that never sent,
	// the good one served the response, and nothing went outside the pools.
	tr := TrafficSnapshot()
	if dead := tr["leaf_dead"]; dead.Attempts != 1 || dead.SendFailures != 1 {
		t.Fatalf("dead leaf traffic = %+v", dead)
	}
	if good := tr["leaf_good"]; good.Attempts != 1 || good.CompleteDownloads != 1 || good.Download != 2 {
		t.Fatalf("good leaf traffic = %+v", good)
	}
	if direct := tr[DirectRoute]; direct.Attempts != 0 {
		t.Fatalf("pooled request also counted outside the pools: %+v", direct)
	}
	if okHits.Load() != 1 {
		t.Fatalf("goodProxy hits = %d, want 1", okHits.Load())
	}
	if LeafHealthOf("leaf_dead").Status != PoolHealthDead {
		t.Fatalf("leaf_dead was not marked dead after pre-egress dial failure")
	}

	// Now saturate leaf_good (MaxConcurrent=1) while leaf_dead is dead -> expect PoolError{Exhausted: true}
	if !tryAcquirePoolSlot("leaf_good", 1) {
		t.Fatal("failed to reserve slot")
	}
	defer releasePoolSlot("leaf_good")
	req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://api.example.test/v1/models", nil)
	_, err2 := client.Do(req2)
	var pe *PoolError
	if !errors.As(err2, &pe) || !pe.Exhausted {
		t.Fatalf("expected exhausted PoolError, got %v", err2)
	}
}

func TestStripRelayHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("x-magpie-relay-error", "1")
	h.Set("X-Magpie-Relay-Token", "secret")
	h.Set("X-Relay-Auth", "auth-secret")
	h.Set("x-relay-custom", "custom")
	h.Set("Via", "1.1 edge")
	h.Set("CDN-Loop", "cloudflare")
	h.Set("True-Client-IP", "203.0.113.10")
	h.Set("Connection", "Keep-Alive, X-Hop-Custom")
	h.Set("X-Hop-Custom", "hop-value")
	h.Set("Keep-Alive", "timeout=5")
	h.Set("Content-Type", "application/json")
	h.Set("X-Request-Id", "req-123")

	stripRelayHeaders(h)

	for _, stripped := range []string{
		"x-magpie-relay-error",
		"X-Magpie-Relay-Token",
		"X-Relay-Auth",
		"x-relay-custom",
		"Via",
		"CDN-Loop",
		"True-Client-IP",
		"Connection",
		"X-Hop-Custom",
		"Keep-Alive",
	} {
		if got := h.Get(stripped); got != "" {
			t.Errorf("header %q was not stripped: got %q", stripped, got)
		}
	}
	if got := h.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	if got := h.Get("X-Request-Id"); got != "req-123" {
		t.Errorf("X-Request-Id = %q, want req-123", got)
	}
}
