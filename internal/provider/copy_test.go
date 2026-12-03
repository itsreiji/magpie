package provider

import (
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/yetone/magpie/internal/settings"
)

// A copy of a provider (#268) is added beside it with its keys, balance
// token, Volcengine access key (#1427) and routing, the same key on the same host being what was asked
// for; a key pasted in the form is the copy's own, and a signed-in
// account has no copy.
func TestAddCopy(t *testing.T) {
	isolate(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	src := Provider{ID: "relay", Name: "Relay", Chat: "https://api.relay.example/v1", Key: "sk-1", KeyName: "main",
		Keys: []KeyAccount{{Name: "spare", Key: "sk-2"}}, Routing: "rotate", BalanceToken: "tok", AccessKeyID: "AK-1", SecretAccessKey: "SK-1", SessionToken: "ST-1",
		Headers: map[string]string{"X-Org": "acme"}, Fallback: []string{"other/m"},
		BalanceURL: "https://api.relay.example/q?key={key}", BalancePath: "balance"}
	if err := Save(src); err != nil {
		t.Fatal(err)
	}
	// the form: what it shows of the provider, the key left blank
	form := Provider{Name: "Relay copy", Chat: src.Chat, Headers: src.Headers, BalanceURL: src.BalanceURL, BalancePath: src.BalancePath, Models: []string{"m"}}
	if _, err := Add(form); err == nil {
		t.Fatal("a plain Add without a key")
	}
	form.Key = "sk-1"
	if _, err := Add(form); err == nil {
		t.Fatal("a plain Add took the same key on the same host")
	}
	form.Key = ""
	id, err := AddCopy(form, "relay")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Find(id)
	if err != nil {
		t.Fatal(err)
	}
	if id != "relay-copy" || c.Name != "Relay copy" || c.Key != "sk-1" || c.KeyName != "main" || len(c.Keys) != 1 || c.Keys[0].Key != "sk-2" ||
		c.Routing != "rotate" || c.BalanceToken != "tok" || c.AccessKeyID != "AK-1" || c.SecretAccessKey != "SK-1" || c.SessionToken != "ST-1" || !slices.Equal(c.Fallback, src.Fallback) || c.BalanceURL != src.BalanceURL {
		t.Fatalf("copy: %+v", c)
	}
	// again, under the next free id and name, with a key of its own: a
	// different account, so from's balance token is not inherited (it would
	// ask from's account and show its balance twice, the copy's own never).
	form.Key = "sk-9"
	id, err = AddCopy(form, "relay")
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := Find(id); id != "relay-copy-2" || c.Name != "Relay copy 2" || c.Key != "sk-9" || len(c.Keys) != 0 || c.BalanceToken != "" {
		t.Fatalf("second copy %s: %+v", id, c)
	}
	if _, err := AddCopy(form, "nope"); err == nil {
		t.Fatal("a copy of nothing")
	}
}

// A copy is in no routing group, so "Only through routing groups" taken
// from its original left it serving nothing, in no agent's list (Sec_211
// on X: "0-onaiproxy 副本" missing from Codex's list with its original).
func TestAddCopyIsListed(t *testing.T) {
	isolate(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	if err := Save(Provider{ID: "relay", Name: "Relay", Chat: "http://127.0.0.1:1/v1", Key: "sk-1", Models: []string{"m"}, Unlisted: true}); err != nil {
		t.Fatal(err)
	}
	id, err := AddCopy(Provider{Name: "Relay copy", Chat: "http://127.0.0.1:1/v1", Models: []string{"m"}}, "relay")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Find(id)
	if err != nil || c.Unlisted {
		t.Fatalf("copy %s: %+v %v", id, c, err)
	}
	if !slices.ContainsFunc(Catalog(), func(e Entry) bool { return e.ID == id+"/m" }) {
		t.Fatalf("%s/m not in the catalog", id)
	}
}

func TestAddCopyCarriesLegacyKeyProxies(t *testing.T) {
	providerFileHome(t)
	src := saveCopyProxySource(t)
	primaryID, spareID := keyID(src.Key), keyID(src.Keys[0].Key)

	id, err := AddCopy(Provider{Name: "Relay copy", Chat: src.Chat}, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	copy, err := Find(id)
	if err != nil {
		t.Fatal(err)
	}
	wantProxies := map[string]string{
		primaryID: "http://127.0.0.1:8301",
		spareID:   "http://127.0.0.1:8302",
	}
	if !reflect.DeepEqual(copy.AccountProxies, wantProxies) {
		t.Fatalf("copied legacy key proxies = %#v, want %#v", copy.AccountProxies, wantProxies)
	}
	original, err := Find(src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if original.AccountProxies[primaryID] != wantProxies[primaryID] {
		t.Fatalf("copy's legacy map shares source state: source=%#v", original.AccountProxies)
	}
}

func TestAddCopyCarriesOrderedKeyProxyPoolsAndFallback(t *testing.T) {
	providerFileHome(t)
	src := saveCopyProxySource(t)
	primaryID, spareID := keyID(src.Key), keyID(src.Keys[0].Key)
	id, err := AddCopy(Provider{Name: "Relay copy", Chat: src.Chat}, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	copy, err := Find(id)
	if err != nil {
		t.Fatal(err)
	}
	wantPools := map[string]settings.PoolBinding{
		primaryID: {PoolIDs: []string{"source-a", "source-b"}, AllowLegacyFallback: true},
		spareID:   {PoolIDs: []string{}, AllowLegacyFallback: true},
	}
	if !reflect.DeepEqual(copy.KeyProxyPools, wantPools) {
		t.Fatalf("copied key pool bindings = %#v, want %#v", copy.KeyProxyPools, wantPools)
	}

	// A copy can be edited without changing the original provider's saved
	// per-key routing.
	copy.AccountProxies[primaryID] = "http://127.0.0.1:8399"
	copy.KeyProxyPools[primaryID].PoolIDs[0] = "changed-pool"
	original, err := Find(src.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(original.KeyProxyPools, wantPools) || original.AccountProxies[primaryID] != "http://127.0.0.1:8301" {
		t.Fatalf("editing copy changed source routing: proxies=%#v pools=%#v", original.AccountProxies, original.KeyProxyPools)
	}
}

func TestAddCopyUsesExplicitKeyProxyPolicies(t *testing.T) {
	t.Run("replacement", func(t *testing.T) {
		providerFileHome(t)
		src := saveCopyProxySource(t)
		primaryID := keyID(src.Key)
		legacy := map[string]string{primaryID: "http://127.0.0.1:8201"}
		pools := map[string]settings.PoolBinding{primaryID: {PoolIDs: []string{"replacement"}}}
		id, err := AddCopy(Provider{Name: "Replacement copy", Chat: src.Chat, AccountProxies: legacy, KeyProxyPools: pools}, src.ID)
		if err != nil {
			t.Fatal(err)
		}
		copy, err := Find(id)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(copy.AccountProxies, legacy) || !reflect.DeepEqual(copy.KeyProxyPools, pools) {
			t.Fatalf("explicit proxy policies = legacy %#v, pools %#v; want %#v, %#v", copy.AccountProxies, copy.KeyProxyPools, legacy, pools)
		}
	})

	t.Run("empty maps clear inherited policies", func(t *testing.T) {
		providerFileHome(t)
		src := saveCopyProxySource(t)
		id, err := AddCopy(Provider{
			Name: "Cleared copy", Chat: src.Chat,
			AccountProxies: map[string]string{}, KeyProxyPools: map[string]settings.PoolBinding{},
		}, src.ID)
		if err != nil {
			t.Fatal(err)
		}
		copy, err := Find(id)
		if err != nil {
			t.Fatal(err)
		}
		if len(copy.AccountProxies) != 0 || len(copy.KeyProxyPools) != 0 {
			t.Fatalf("empty maps did not clear copied proxy policies: legacy %#v, pools %#v", copy.AccountProxies, copy.KeyProxyPools)
		}
	})
}

func TestAddCopyWithNewKeyDoesNotCopyKeyRouting(t *testing.T) {
	providerFileHome(t)
	src := saveCopyProxySource(t)
	newKey := "synthetic-copy-only-key"
	id, err := AddCopy(Provider{Name: "New key copy", Chat: src.Chat, Key: newKey}, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	copy, err := Find(id)
	if err != nil {
		t.Fatal(err)
	}
	if copy.Key != newKey || len(copy.Keys) != 0 || len(copy.AccountProxies) != 0 || len(copy.KeyProxyPools) != 0 {
		t.Fatalf("new-key copy inherited source routing or keys: %+v", copy)
	}
}

func saveCopyProxySource(t *testing.T) Provider {
	t.Helper()
	key, spare := "synthetic-copy-source-key", "synthetic-copy-source-spare"
	keyID, spareID := keyID(key), keyID(spare)
	p := Provider{
		ID: "relay", Name: "Relay", Chat: "https://relay.example.invalid/v1", Key: key,
		Keys: []KeyAccount{{Name: "spare", Key: spare}},
		AccountProxies: map[string]string{
			keyID:        "http://127.0.0.1:8301",
			spareID:      "http://127.0.0.1:8302",
			"0123456789": "http://127.0.0.1:8303",
		},
		KeyProxyPools: map[string]settings.PoolBinding{
			keyID:        {PoolIDs: []string{"source-a", "source-b"}, AllowLegacyFallback: true},
			spareID:      {AllowLegacyFallback: true},
			"0123456789": {PoolIDs: []string{"stale-pool"}},
		},
	}
	if err := Save(p); err != nil {
		t.Fatal(err)
	}
	return p
}
