package netproxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/yetone/magpie/internal/settings"
)

// PoolHealthStatus represents the in-memory liveness state of a leaf pool.
type PoolHealthStatus string

const (
	PoolHealthUnknown PoolHealthStatus = "unknown"
	PoolHealthHealthy PoolHealthStatus = "healthy"
	PoolHealthDead    PoolHealthStatus = "dead"
)

// LeafHealth holds process-lifetime probe results for one endpoint leaf pool.
type LeafHealth struct {
	Status              PoolHealthStatus `json:"status"`
	TestedAt            int64            `json:"testedAt,omitempty"`
	LatencyMS           int64            `json:"latencyMS,omitempty"`
	StatusCode          int              `json:"statusCode,omitempty"`
	Error               string           `json:"error,omitempty"`
	ConsecutiveFailures int              `json:"consecutiveFailures,omitempty"`
}

// MemberStats holds process-lifetime request metrics for a group member or direct leaf.
type MemberStats struct {
	Attempts     int64 `json:"attempts"`
	Success      int64 `json:"success"`
	Failure      int64 `json:"failure"`
	InFlight     int64 `json:"inFlight"`
	LatencySumMS int64 `json:"latencySumMS"`
	LatencyCount int64 `json:"latencyCount"`
}

type statsKey struct {
	groupID  string
	memberID string
}

type stickyKey struct {
	groupID string
	keyID   string
}

type stickyEntry struct {
	memberID  string
	expiresAt time.Time
}

type poolRuntimeStore struct {
	mu       sync.Mutex
	health   map[string]LeafHealth
	inFlight map[string]int
	stats    map[statsKey]MemberStats
	sticky   map[stickyKey]stickyEntry
	rr       map[string]uint64
}

var poolRuntime = &poolRuntimeStore{
	health:   make(map[string]LeafHealth),
	inFlight: make(map[string]int),
	stats:    make(map[statsKey]MemberStats),
	sticky:   make(map[stickyKey]stickyEntry),
	rr:       make(map[string]uint64),
}

// ResetPoolRuntimeForTest clears all in-memory pool runtime state for tests.
func ResetPoolRuntimeForTest() {
	poolRuntime.mu.Lock()
	defer poolRuntime.mu.Unlock()
	poolRuntime.health = make(map[string]LeafHealth)
	poolRuntime.inFlight = make(map[string]int)
	poolRuntime.stats = make(map[statsKey]MemberStats)
	poolRuntime.sticky = make(map[stickyKey]stickyEntry)
	poolRuntime.rr = make(map[string]uint64)
}

// ClearPoolRuntime removes runtime health, sticky, and RR state for poolID.
func ClearPoolRuntime(poolID string) {
	poolRuntime.mu.Lock()
	defer poolRuntime.mu.Unlock()
	delete(poolRuntime.health, poolID)
	delete(poolRuntime.inFlight, poolID)
	delete(poolRuntime.rr, poolID)
	for k := range poolRuntime.sticky {
		if k.groupID == poolID {
			delete(poolRuntime.sticky, k)
		}
	}
	for k := range poolRuntime.stats {
		if k.groupID == poolID || (k.groupID == "" && k.memberID == poolID) {
			delete(poolRuntime.stats, k)
		}
	}
}

// LeafHealthOf returns the current in-memory health state for a leaf pool.
func LeafHealthOf(poolID string) LeafHealth {
	poolRuntime.mu.Lock()
	defer poolRuntime.mu.Unlock()
	h, ok := poolRuntime.health[poolID]
	if !ok {
		return LeafHealth{Status: PoolHealthUnknown}
	}
	return h
}

// RecordLeafProbe updates leaf health after a health check probe.
// Three consecutive failures mark dead; one success restores healthy.
func RecordLeafProbe(poolID string, statusCode int, latency time.Duration, err error) {
	poolRuntime.mu.Lock()
	defer poolRuntime.mu.Unlock()
	h := poolRuntime.health[poolID]
	h.TestedAt = time.Now().UnixMilli()
	h.LatencyMS = latency.Milliseconds()
	h.StatusCode = statusCode
	if err == nil {
		h.Status = PoolHealthHealthy
		h.ConsecutiveFailures = 0
		h.Error = ""
		poolRuntime.health[poolID] = h
		return
	}
	h.ConsecutiveFailures++
	h.Error = sanitizePoolRuntimeError(err.Error())
	if h.ConsecutiveFailures >= 3 {
		h.Status = PoolHealthDead
	} else if h.Status == "" {
		h.Status = PoolHealthUnknown
	}
	poolRuntime.health[poolID] = h
}

// MarkLeafDead immediately marks a leaf dead after a proven pre-egress dial failure.
func MarkLeafDead(poolID string, reason string) {
	poolRuntime.mu.Lock()
	defer poolRuntime.mu.Unlock()
	h := poolRuntime.health[poolID]
	h.Status = PoolHealthDead
	h.TestedAt = time.Now().UnixMilli()
	if h.ConsecutiveFailures < 3 {
		h.ConsecutiveFailures = 3
	}
	if reason != "" {
		h.Error = sanitizePoolRuntimeError(reason)
	}
	poolRuntime.health[poolID] = h
}

// MemberStatsOf returns process-lifetime stats for a group member.
func MemberStatsOf(groupID, memberID string) MemberStats {
	poolRuntime.mu.Lock()
	defer poolRuntime.mu.Unlock()
	return poolRuntime.stats[statsKey{groupID: groupID, memberID: memberID}]
}

// LeafStatsOf returns process-lifetime stats for a directly bound leaf pool.
func LeafStatsOf(poolID string) MemberStats {
	return MemberStatsOf("", poolID)
}

func tryAcquirePoolSlot(leafID string, maxConcurrent int) bool {
	if maxConcurrent <= 0 {
		maxConcurrent = settings.DefaultPoolMaxConcurrent
	}
	poolRuntime.mu.Lock()
	defer poolRuntime.mu.Unlock()
	if poolRuntime.inFlight[leafID] >= maxConcurrent {
		return false
	}
	poolRuntime.inFlight[leafID]++
	return true
}

func releasePoolSlot(leafID string) {
	poolRuntime.mu.Lock()
	defer poolRuntime.mu.Unlock()
	if n := poolRuntime.inFlight[leafID]; n > 1 {
		poolRuntime.inFlight[leafID] = n - 1
	} else {
		delete(poolRuntime.inFlight, leafID)
	}
}

func recordAttemptStart(groupID, memberID string) {
	poolRuntime.mu.Lock()
	defer poolRuntime.mu.Unlock()
	k := statsKey{groupID: groupID, memberID: memberID}
	st := poolRuntime.stats[k]
	st.Attempts++
	st.InFlight++
	poolRuntime.stats[k] = st
}

func recordAttemptLatency(groupID, memberID string, latency time.Duration) {
	poolRuntime.mu.Lock()
	defer poolRuntime.mu.Unlock()
	k := statsKey{groupID: groupID, memberID: memberID}
	st := poolRuntime.stats[k]
	st.LatencySumMS += latency.Milliseconds()
	st.LatencyCount++
	poolRuntime.stats[k] = st
}

func recordAttemptFinish(groupID, memberID string, success bool) {
	poolRuntime.mu.Lock()
	defer poolRuntime.mu.Unlock()
	k := statsKey{groupID: groupID, memberID: memberID}
	st := poolRuntime.stats[k]
	if st.InFlight > 0 {
		st.InFlight--
	}
	if success {
		st.Success++
	} else {
		st.Failure++
	}
	poolRuntime.stats[k] = st
}

func recordAttemptResult(groupID, memberID string, latency time.Duration, success bool) {
	recordAttemptLatency(groupID, memberID, latency)
	recordAttemptFinish(groupID, memberID, success)
}

func nextRRCursor(groupID string) uint64 {
	poolRuntime.mu.Lock()
	defer poolRuntime.mu.Unlock()
	c := poolRuntime.rr[groupID]
	poolRuntime.rr[groupID] = c + 1
	return c
}

func getStickyMember(groupID, keyID string, now time.Time) (string, bool) {
	if keyID == "" {
		return "", false
	}
	poolRuntime.mu.Lock()
	defer poolRuntime.mu.Unlock()
	e, ok := poolRuntime.sticky[stickyKey{groupID: groupID, keyID: keyID}]
	if !ok || now.After(e.expiresAt) {
		return "", false
	}
	return e.memberID, true
}

func setStickyMember(groupID, keyID, memberID string, ttl time.Duration, now time.Time) {
	if keyID == "" {
		return
	}
	poolRuntime.mu.Lock()
	defer poolRuntime.mu.Unlock()
	poolRuntime.sticky[stickyKey{groupID: groupID, keyID: keyID}] = stickyEntry{
		memberID:  memberID,
		expiresAt: now.Add(ttl),
	}
}

func sanitizePoolRuntimeError(msg string) string {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return "probe failed"
	}
	// Redact any embedded URL userinfo such as http://user:pass@host.
	if strings.Contains(msg, "@") && strings.Contains(msg, "://") {
		words := strings.Fields(msg)
		for i, w := range words {
			if strings.Contains(w, "://") && strings.Contains(w, "@") {
				if u, err := url.Parse(strings.TrimRight(w, ".,;:)\"'")); err == nil && u.User != nil {
					u.User = nil
					words[i] = u.String()
				}
			}
		}
		msg = strings.Join(words, " ")
	}
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return msg
}

var (
	relayProbeClient = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	forwardProbeClient = &http.Client{Transport: Dispatch(&http.Transport{}), Timeout: 10 * time.Second}
)

// ProbePoolLeaf performs a single reachability check for a leaf pool without
// sending provider credentials.
func ProbePoolLeaf(ctx context.Context, p settings.ProxyPool) (int, time.Duration, error) {
	return ProbePoolLeafWithClient(ctx, p, nil)
}

// ProbePoolLeafWithClient performs a single reachability check for a leaf pool
// without sending provider credentials, using client for relay probes when non-nil.
func ProbePoolLeafWithClient(ctx context.Context, p settings.ProxyPool, client *http.Client) (int, time.Duration, error) {
	if p.Kind != "http" {
		if strings.TrimSpace(p.Token) == "" {
			return 0, 0, errors.New("relay token is missing")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, p.Endpoint, nil)
		if err != nil {
			return 0, 0, errors.New("relay endpoint is invalid")
		}
		if p.Kind == "cloudflare" || p.Kind == "vercel" {
			req.Header.Set("x-relay-auth", p.Token)
		} else {
			req.Header.Set("X-Magpie-Relay-Token", p.Token)
		}
		req.Header.Set("User-Agent", "Magpie-ProxyPool/1")
		if client == nil {
			client = relayProbeClient
		}
		start := time.Now()
		resp, err := client.Do(req)
		latency := time.Since(start)
		if err != nil {
			return 0, latency, fmt.Errorf("relay health request failed: %s", sanitizePoolRuntimeError(err.Error()))
		}
		defer resp.Body.Close()
		okStatus := resp.StatusCode == http.StatusNoContent || ((p.Kind == "cloudflare" || p.Kind == "vercel") && resp.StatusCode == http.StatusBadRequest)
		if !okStatus {
			return resp.StatusCode, latency, fmt.Errorf("relay health check returned HTTP %d, expected 204", resp.StatusCode)
		}
		return resp.StatusCode, latency, nil
	}
	addr, ok := settings.ResolveProxy(p.Endpoint)
	if !ok {
		return 0, 0, errors.New("saved proxy is unavailable")
	}
	// A health probe is magpie's own request, not provider traffic.
	req, err := http.NewRequestWithContext(WithoutMeter(With(ctx, addr)), http.MethodHead, "https://www.google.com/generate_204", nil)
	if err != nil {
		return 0, 0, err
	}
	start := time.Now()
	resp, err := forwardProbeClient.Do(req)
	latency := time.Since(start)
	if err != nil {
		return 0, latency, fmt.Errorf("proxy health request failed: %s", sanitizePoolRuntimeError(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return resp.StatusCode, latency, fmt.Errorf("proxy health check returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, latency, nil
}
