package netproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/settings"
)

func TestPoolMonitorImmediateAndDeduplicated(t *testing.T) {
	ResetPoolRuntimeForTest()
	original, err := settings.LoadChecked()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = settings.Save(original) })

	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	origClient := relayProbeClient
	relayProbeClient = srv.Client()
	defer func() { relayProbeClient = origClient }()

	working := original
	working.ProxyPools = []settings.ProxyPool{
		{ID: "leaf_shared", Name: "SharedRelay", Kind: "cloudflare", Endpoint: srv.URL, Token: "tok-123", AllowedOrigins: []string{"https://api.example.test"}, Enabled: true, HealthIntervalSeconds: 60},
		{ID: "grp_a", Name: "GA", Kind: settings.PoolKindGroup, Enabled: true, Members: []settings.ProxyPoolMember{{ID: "ma", PoolID: "leaf_shared", Enabled: true, Weight: 1}}},
		{ID: "grp_b", Name: "GB", Kind: settings.PoolKindGroup, Enabled: true, Members: []settings.ProxyPoolMember{{ID: "mb", PoolID: "leaf_shared", Enabled: true, Weight: 1}}},
	}
	if err := settings.Save(working); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		StartPoolMonitor(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if LeafHealthOf("leaf_shared").Status == PoolHealthHealthy {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	<-done

	if got := LeafHealthOf("leaf_shared").Status; got != PoolHealthHealthy {
		t.Fatalf("leaf_shared status = %q, want healthy", got)
	}
	if hits.Load() != 1 {
		t.Fatalf("shared leaf probed %d times on immediate pass, want 1", hits.Load())
	}
}
