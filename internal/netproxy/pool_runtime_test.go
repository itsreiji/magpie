package netproxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/settings"
)

func TestLeafHealthTransitions(t *testing.T) {
	ResetPoolRuntimeForTest()
	if h := LeafHealthOf("leaf1"); h.Status != PoolHealthUnknown {
		t.Fatalf("initial status = %q, want %q", h.Status, PoolHealthUnknown)
	}
	RecordLeafProbe("leaf1", 502, 10*time.Millisecond, errors.New("bad gateway"))
	RecordLeafProbe("leaf1", 502, 10*time.Millisecond, errors.New("bad gateway"))
	if h := LeafHealthOf("leaf1"); h.Status == PoolHealthDead || h.ConsecutiveFailures != 2 {
		t.Fatalf("after 2 failures: %+v", h)
	}
	RecordLeafProbe("leaf1", 502, 10*time.Millisecond, errors.New("bad gateway"))
	if h := LeafHealthOf("leaf1"); h.Status != PoolHealthDead || h.ConsecutiveFailures != 3 {
		t.Fatalf("after 3 failures: %+v", h)
	}
	RecordLeafProbe("leaf1", 204, 15*time.Millisecond, nil)
	if h := LeafHealthOf("leaf1"); h.Status != PoolHealthHealthy || h.ConsecutiveFailures != 0 || h.LatencyMS != 15 {
		t.Fatalf("after recovery: %+v", h)
	}
	MarkLeafDead("leaf1", "dial failed")
	if h := LeafHealthOf("leaf1"); h.Status != PoolHealthDead {
		t.Fatalf("after MarkLeafDead: %+v", h)
	}
}

func TestEndpointConcurrencyCap(t *testing.T) {
	ResetPoolRuntimeForTest()
	if !tryAcquirePoolSlot("leaf_cap", 2) {
		t.Fatal("slot 1 failed")
	}
	if !tryAcquirePoolSlot("leaf_cap", 2) {
		t.Fatal("slot 2 failed")
	}
	if tryAcquirePoolSlot("leaf_cap", 2) {
		t.Fatal("slot 3 succeeded over cap 2")
	}
	releasePoolSlot("leaf_cap")
	if !tryAcquirePoolSlot("leaf_cap", 2) {
		t.Fatal("slot after release failed")
	}
	releasePoolSlot("leaf_cap")
	releasePoolSlot("leaf_cap")
}

func TestMemberStatsAccumulation(t *testing.T) {
	ResetPoolRuntimeForTest()
	recordAttemptStart("grp1", "mem1")
	recordAttemptResult("grp1", "mem1", 25*time.Millisecond, true)
	recordAttemptStart("grp1", "mem1")
	recordAttemptResult("grp1", "mem1", 5*time.Millisecond, false)
	recordAttemptStart("grp2", "mem2")

	s1 := MemberStatsOf("grp1", "mem1")
	if s1.Attempts != 2 || s1.Success != 1 || s1.Failure != 1 || s1.InFlight != 0 || s1.LatencySumMS != 30 || s1.LatencyCount != 2 {
		t.Fatalf("unexpected s1 stats: %+v", s1)
	}
	s2 := MemberStatsOf("grp2", "mem2")
	if s2.Attempts != 1 || s2.InFlight != 1 {
		t.Fatalf("unexpected s2 stats: %+v", s2)
	}
	recordAttemptResult("grp2", "mem2", 10*time.Millisecond, true)
	if s2 = MemberStatsOf("grp2", "mem2"); s2.InFlight != 0 || s2.Success != 1 {
		t.Fatalf("unexpected s2 stats after finish: %+v", s2)
	}
}

func TestProbePoolLeafRelayAuth(t *testing.T) {
	ResetPoolRuntimeForTest()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.Header.Get("x-relay-auth") != "secret-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// OmniRoute deployed workers return 400 missing x-relay-target when auth passes.
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	origClient := relayProbeClient
	relayProbeClient = srv.Client()
	defer func() { relayProbeClient = origClient }()

	p := settings.ProxyPool{ID: "r1", Kind: "cloudflare", Endpoint: srv.URL, Token: "secret-tok"}
	code, _, err := ProbePoolLeaf(context.Background(), p)
	if err != nil || code != http.StatusBadRequest {
		t.Fatalf("ProbePoolLeaf failed: code=%d err=%v", code, err)
	}
	pBad := settings.ProxyPool{ID: "r2", Kind: "vercel", Endpoint: srv.URL, Token: "wrong-tok"}
	if _, _, err := ProbePoolLeaf(context.Background(), pBad); err == nil {
		t.Fatal("expected error for unauthorized OmniRoute probe")
	}
}

func TestProbePoolLeafRejectsRedirectBeforeSendingToken(t *testing.T) {
	for _, kind := range []string{"cloudflare", "vercel", "deno", "netlify"} {
		t.Run(kind, func(t *testing.T) {
			var leaked atomic.Bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redirected" {
					leaked.Store(r.Header.Get("x-relay-auth") != "" || r.Header.Get("X-Magpie-Relay-Token") != "")
					w.WriteHeader(http.StatusNoContent)
					return
				}
				http.Redirect(w, r, "/redirected", http.StatusFound)
			}))
			defer srv.Close()
			original := relayProbeClient
			client := *original
			client.Transport = srv.Client().Transport
			relayProbeClient = &client
			t.Cleanup(func() { relayProbeClient = original })
			code, _, err := ProbePoolLeaf(context.Background(), settings.ProxyPool{Kind: kind, Endpoint: srv.URL, Token: "secret-token"})
			if leaked.Load() {
				t.Error("relay token was sent to redirect destination")
			}
			if err == nil || code != http.StatusFound {
				t.Errorf("redirect probe = (%d, %v), want 302 and failure", code, err)
			}
		})
	}
}
