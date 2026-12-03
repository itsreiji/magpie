package provider

import (
	"context"
	"reflect"
	"testing"

	"github.com/yetone/magpie/internal/netproxy"
	"github.com/yetone/magpie/internal/settings"
)

func TestKeyPoolBindingFollowsSelectedKey(t *testing.T) {
	first, second := "first-upstream-secret", "second-upstream-secret"
	a, b := keyID(first), keyID(second)
	p := Provider{ID: "relay", Key: first, KeyProxyPools: map[string]settings.PoolBinding{
		a: {PoolIDs: []string{"pool-a", "pool-b"}},
		b: {PoolIDs: []string{"pool-c"}, AllowLegacyFallback: true},
	}}
	got := p.KeyPoolBinding()
	if len(got.PoolIDs) != 2 || got.PoolIDs[0] != "pool-a" || got.PoolIDs[1] != "pool-b" {
		t.Fatalf("first key binding = %+v", got)
	}
	p = p.WithKey(KeyAccount{Key: second})
	got = p.KeyPoolBinding()
	if len(got.PoolIDs) != 1 || got.PoolIDs[0] != "pool-c" || !got.AllowLegacyFallback {
		t.Fatalf("second key binding = %+v", got)
	}
	if !netproxy.HasPools(p.Via(context.Background())) {
		t.Fatal("selected upstream key did not scope its pool binding")
	}
}

func TestProviderSaveKeyProxyPoolsOmissionAndClear(t *testing.T) {
	providerFileHome(t)
	const key = "synthetic-upstream-secret"
	keyID := keyID(key)
	p := Provider{
		ID: "relay", Chat: "https://relay.example.invalid/v1", Key: key,
		KeyProxyPools: map[string]settings.PoolBinding{keyID: {PoolIDs: []string{"pool-a"}}},
	}
	if err := Save(p); err != nil {
		t.Fatal(err)
	}

	// Omission means an editor that did not send this field preserves it.
	p.Name = "Renamed"
	p.KeyProxyPools = nil
	if err := Save(p); err != nil {
		t.Fatal(err)
	}
	got, err := Find(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.KeyProxyPools, map[string]settings.PoolBinding{keyID: {PoolIDs: []string{"pool-a"}}}) {
		t.Fatalf("omitted key proxy pools = %#v, want existing binding retained", got.KeyProxyPools)
	}

	// An explicitly supplied empty map means remove every binding.
	p.KeyProxyPools = map[string]settings.PoolBinding{}
	if err := Save(p); err != nil {
		t.Fatal(err)
	}
	got, err = Find(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.KeyProxyPools) != 0 {
		t.Fatalf("empty key proxy pools did not clear bindings: %#v", got.KeyProxyPools)
	}
}

func TestKeyProxyPoolNormalizationKeepsFingerprintID(t *testing.T) {
	// KeyProxyPools keys are the already-computed 10-character KeyID shown
	// by /api/providers, not plaintext API keys to hash again.
	const keyID = "0123456789"
	want := settings.PoolBinding{PoolIDs: []string{"pool-a"}}
	got := normalKeyProxyPools(map[string]settings.PoolBinding{keyID: want})
	if !reflect.DeepEqual(got, map[string]settings.PoolBinding{keyID: want}) {
		t.Fatalf("normalized key pool binding = %#v, want the fingerprint binding retained", got)
	}
	if err := checkKeyProxyPools(map[string]settings.PoolBinding{keyID: want}); err != nil {
		t.Fatalf("valid key fingerprint rejected: %v", err)
	}
}

func TestKeyPoolBindingNeverAppliesToUnselectedCredential(t *testing.T) {
	p := Provider{ID: "relay", KeyProxyPools: map[string]settings.PoolBinding{
		keyID("upstream-secret"): {PoolIDs: []string{"pool-a"}},
	}}
	if got := p.KeyPoolBinding(); len(got.PoolIDs) != 0 {
		t.Fatalf("provider without selected key inherited pools: %+v", got)
	}
	if netproxy.HasPools(p.Via(context.Background())) {
		t.Fatal("provider without selected key inherited a pool context")
	}
}
