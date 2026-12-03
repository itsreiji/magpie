package settings

import (
	"strings"
	"testing"
	"time"
)

func TestValidateProxyPool(t *testing.T) {
	valid := ProxyPool{ID: "pool_1", Name: "Relay", Kind: "cloudflare", Endpoint: "https://relay.example.test/forward", AllowedOrigins: []string{"https://api.example.test"}}
	if err := ValidateProxyPool(valid); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*ProxyPool){
		func(p *ProxyPool) { p.Kind = "unknown" },
		func(p *ProxyPool) { p.Endpoint = "http://relay.example.test" },
		func(p *ProxyPool) { p.Endpoint = "https://user:pass@relay.example.test" },
		func(p *ProxyPool) { p.Endpoint = "https://relay.example.test/?token=secret" },
		func(p *ProxyPool) { p.AllowedOrigins = []string{"https://example.test/path"} },
		func(p *ProxyPool) { p.Kind, p.Endpoint = "http", "http://proxy.example.test:8080" },
	} {
		p := valid
		mutate(&p)
		if err := ValidateProxyPool(p); err == nil {
			t.Errorf("accepted invalid pool: %+v", p)
		}
	}
	if got := NewProxyPoolID(); !strings.HasPrefix(got, "pp") || !validProxyID(got) {
		t.Fatalf("generated id %q is invalid", got)
	}
}

func TestMergeProxyPoolsKeepsLocalTokenAndResetsHealthWhenEndpointChanges(t *testing.T) {
	cur := []ProxyPool{{ID: "p1", Name: "Old", Kind: "deno", Endpoint: "https://old.example.test", Token: "local", TestedAt: 12345, TestStatus: "ok", TestLatencyMS: 12}}
	incoming := []ProxyPool{{ID: "p1", Name: "New", Kind: "deno", Endpoint: "https://new.example.test"}, {ID: "p2", Name: "Other", Kind: "http", Endpoint: "@px"}}
	got := MergeProxyPools(cur, incoming, false)
	if len(got) != 2 || got[0].Endpoint != incoming[0].Endpoint || got[0].Token != "local" || got[0].TestStatus != "" || got[0].TestLatencyMS != 0 {
		t.Fatalf("keyless merge did not retain secret and reset stale health: %+v", got)
	}
	portable := PortableProxyPools(cur, false)
	if portable[0].Token != "" || portable[0].TestedAt != 0 || portable[0].TestStatus != "" || portable[0].TestLatencyMS != 0 {
		t.Fatalf("portable record retained secret or health: %+v", portable[0])
	}
}

func TestValidateGroupPoolAndLeafDefaults(t *testing.T) {
	leaf := ProxyPool{ID: "leaf_1", Name: "Leaf 1", Kind: "cloudflare", Endpoint: "https://relay.example.test", AllowedOrigins: []string{"https://api.example.test"}}
	if EffectiveTimeout(leaf).Milliseconds() != DefaultPoolTimeoutMS {
		t.Fatalf("default timeout = %v", EffectiveTimeout(leaf))
	}
	if EffectiveMaxRetries(leaf) != DefaultPoolMaxRetries {
		t.Fatalf("default retries = %d", EffectiveMaxRetries(leaf))
	}
	if EffectiveMaxConcurrent(leaf) != DefaultPoolMaxConcurrent {
		t.Fatalf("default concurrent = %d", EffectiveMaxConcurrent(leaf))
	}
	if EffectiveHealthInterval(leaf).Seconds() != DefaultHealthIntervalSeconds {
		t.Fatalf("default health interval = %v", EffectiveHealthInterval(leaf))
	}

	for _, strat := range []string{"", "round-robin", "random", "least-used", "weighted", "sticky", "latency", "session"} {
		g := ProxyPool{
			ID:       "grp_1",
			Name:     "Group 1",
			Kind:     PoolKindGroup,
			Strategy: strat,
			Members:  []ProxyPoolMember{{ID: "mem_1", PoolID: "leaf_1", Enabled: true, Weight: 10}},
		}
		if err := checkProxyPools([]ProxyPool{leaf, g}); err != nil {
			t.Fatalf("strategy %q rejected: %v", strat, err)
		}
	}

	zeroRetries := 0
	if got := EffectiveMaxRetries(ProxyPool{MaxRetries: &zeroRetries}); got != 0 {
		t.Fatalf("explicit 0 retries = %d, want 0", got)
	}

	negRetries := -1
	overRetries := 8
	for _, bad := range [][]ProxyPool{
		{{ID: "grp_bad", Name: "BadStrat", Kind: PoolKindGroup, Strategy: "unknown"}},
		{{ID: "grp_bad", Name: "HasEndpoint", Kind: PoolKindGroup, Endpoint: "https://x.test"}},
		{{ID: "grp_bad", Name: "HasToken", Kind: PoolKindGroup, Token: "secret"}},
		{{ID: "grp_bad", Name: "BadSticky", Kind: PoolKindGroup, StickyWindowMinutes: 1441}},
		{{ID: "grp_bad", Name: "BadWeight", Kind: PoolKindGroup, Members: []ProxyPoolMember{{ID: "m1", PoolID: "leaf_1", Weight: 101}}}},
		{{ID: "grp_bad", Name: "DupMemberID", Kind: PoolKindGroup, Members: []ProxyPoolMember{{ID: "m1", PoolID: "leaf_1", Weight: 1}, {ID: "m1", PoolID: "leaf_2", Weight: 1}}}},
		{{ID: "grp_bad", Name: "DupMemberPool", Kind: PoolKindGroup, Members: []ProxyPoolMember{{ID: "m1", PoolID: "leaf_1", Weight: 1}, {ID: "m2", PoolID: "leaf_1", Weight: 1}}}},
		{leaf, {ID: "grp_bad", Name: "MissingLeaf", Kind: PoolKindGroup, Members: []ProxyPoolMember{{ID: "m1", PoolID: "missing", Weight: 1}}}},
		{leaf, {ID: "grp_1", Name: "G1", Kind: PoolKindGroup, Members: []ProxyPoolMember{{ID: "m1", PoolID: "leaf_1", Weight: 1}}}, {ID: "grp_2", Name: "G2", Kind: PoolKindGroup, Members: []ProxyPoolMember{{ID: "m2", PoolID: "grp_1", Weight: 1}}}},
		{{ID: "grp_1", Name: "Self", Kind: PoolKindGroup, Members: []ProxyPoolMember{{ID: "m1", PoolID: "grp_1", Weight: 1}}}},
		{{ID: "leaf_bad", Name: "BadTimeout", Kind: "http", Endpoint: "@px", TimeoutMS: 500}},
		{{ID: "leaf_bad", Name: "BadRetriesNeg", Kind: "http", Endpoint: "@px", MaxRetries: &negRetries}},
		{{ID: "leaf_bad", Name: "BadRetriesOver", Kind: "http", Endpoint: "@px", MaxRetries: &overRetries}},
		{{ID: "leaf_bad", Name: "BadConcurrent", Kind: "http", Endpoint: "@px", MaxConcurrent: 2000}},
		{{ID: "leaf_bad", Name: "BadInterval", Kind: "http", Endpoint: "@px", HealthIntervalSeconds: 5}},
	} {
		if err := checkProxyPools(bad); err == nil {
			t.Errorf("accepted invalid pools: %+v", bad)
		}
	}
}

func TestEffectiveTimeoutHonorsConfiguredSixtySeconds(t *testing.T) {
	pool := ProxyPool{TimeoutMS: 60000}
	if got := EffectiveTimeout(pool); got != 60*time.Second {
		t.Fatalf("EffectiveTimeout(%d ms) = %v, want %v", pool.TimeoutMS, got, 60*time.Second)
	}
}
