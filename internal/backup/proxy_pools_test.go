package backup

import (
	"testing"
	"time"

	"github.com/yetone/magpie/internal/settings"
)

func TestProxyPoolsTravelWithProviders(t *testing.T) {
	for _, keys := range []bool{false, true} {
		home(t)
		s := settings.Load()
		s.ProxyPools = []settings.ProxyPool{{ID: "pool1", Name: "Relay", Kind: "deno", Endpoint: "https://relay.example.test", Token: "relay-secret", TestedAt: time.Now().UnixMilli(), TestStatus: "ok", TestLatencyMS: 8}}
		if err := settings.Save(s); err != nil {
			t.Fatal(err)
		}
		b, err := Collect(keys, "test")
		if err != nil {
			t.Fatal(err)
		}
		if b.ProxyPools == nil || len(*b.ProxyPools) != 1 || (keys != ((*b.ProxyPools)[0].Token != "")) || (*b.ProxyPools)[0].TestedAt != 0 || (*b.ProxyPools)[0].TestStatus != "" || (*b.ProxyPools)[0].TestLatencyMS != 0 {
			t.Fatalf("pool portability with keys=%v: %+v", keys, b.ProxyPools)
		}
		home(t)
		s = settings.Load()
		s.ProxyPools = []settings.ProxyPool{{ID: "pool1", Name: "Local", Kind: "deno", Endpoint: "https://local.example.test", Token: "local-secret"}}
		if err := settings.Save(s); err != nil {
			t.Fatal(err)
		}
		if _, err := Restore(b, Parts{Providers: true}); err != nil {
			t.Fatal(err)
		}
		got := settings.Load().ProxyPools
		wantToken := "local-secret"
		if keys {
			wantToken = "relay-secret"
		}
		if len(got) != 1 || got[0].Endpoint != "https://relay.example.test" || got[0].Token != wantToken {
			t.Fatalf("restore with keys=%v replaced local token: %+v", keys, got)
		}
	}
}
