package settings

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	PoolKindGroup                = "group"
	DefaultStickyWindowMinutes   = 30
	DefaultPoolTimeoutMS         = 20000
	DefaultPoolMaxRetries        = 1
	DefaultPoolMaxConcurrent     = 32
	DefaultHealthIntervalSeconds = 60
)

// ProxyPoolMember links one leaf endpoint pool into a logical group.
type ProxyPoolMember struct {
	ID      string `json:"id"`
	PoolID  string `json:"poolID"`
	Enabled bool   `json:"enabled"`
	Weight  int    `json:"weight,omitempty"`
}

// ProxyPool describes one selectable upstream egress route or logical group.
// Token is a write-only relay credential; cloud deployment credentials are never held.
type ProxyPool struct {
	ID                    string            `json:"id"`
	Name                  string            `json:"name"`
	Kind                  string            `json:"kind"`
	Endpoint              string            `json:"endpoint,omitempty"`
	NoProxy               string            `json:"noProxy,omitempty"`
	Token                 string            `json:"token,omitempty"`
	Enabled               bool              `json:"enabled"`
	TestedAt              int64             `json:"testedAt,omitempty"`
	TestStatus            string            `json:"testStatus,omitempty"`
	TestLatencyMS         int64             `json:"testLatencyMS,omitempty"`
	AllowedOrigins        []string          `json:"allowedOrigins,omitempty"`
	Strategy              string            `json:"strategy,omitempty"`
	StickyWindowMinutes   int               `json:"stickyWindowMinutes,omitempty"`
	Members               []ProxyPoolMember `json:"members,omitempty"`
	TimeoutMS             int               `json:"timeoutMS,omitempty"`
	MaxRetries            *int              `json:"maxRetries,omitempty"`
	MaxConcurrent         int               `json:"maxConcurrent,omitempty"`
	HealthIntervalSeconds int               `json:"healthIntervalSeconds,omitempty"`
}

// PoolBinding selects pools in priority order for one provider key.
type PoolBinding struct {
	PoolIDs             []string `json:"poolIDs"`
	AllowLegacyFallback bool     `json:"allowLegacyFallback"`
}

// NewProxyPoolID returns a stable-format random pool identifier.
func NewProxyPoolID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return NewProxyID()
	}
	return "pp" + hex.EncodeToString(b)
}

// ValidPoolStrategy reports whether s is a supported group selection strategy.
func ValidPoolStrategy(s string) bool {
	switch s {
	case "", "round-robin", "random", "least-used", "weighted", "sticky", "latency", "session":
		return true
	default:
		return false
	}
}

// EffectiveStrategy returns the normalized strategy for a group pool.
func EffectiveStrategy(p ProxyPool) string {
	if p.Strategy == "" {
		return "round-robin"
	}
	return p.Strategy
}

// EffectiveStickyWindow returns the sticky window duration for a group pool.
func EffectiveStickyWindow(p ProxyPool) time.Duration {
	m := p.StickyWindowMinutes
	if m <= 0 {
		m = DefaultStickyWindowMinutes
	}
	return time.Duration(m) * time.Minute
}

// EffectiveTimeout returns the whole-request timeout for a leaf pool. It
// remains active while the response body is read and ends when that body closes.
func EffectiveTimeout(p ProxyPool) time.Duration {
	ms := p.TimeoutMS
	if ms <= 0 {
		ms = DefaultPoolTimeoutMS
	}
	return time.Duration(ms) * time.Millisecond
}

// EffectiveMaxRetries returns the per-endpoint pre-egress retry budget.
func EffectiveMaxRetries(p ProxyPool) int {
	if p.MaxRetries == nil {
		return DefaultPoolMaxRetries
	}
	return *p.MaxRetries
}

// EffectiveMaxConcurrent returns the endpoint-wide concurrency cap.
func EffectiveMaxConcurrent(p ProxyPool) int {
	if p.MaxConcurrent <= 0 {
		return DefaultPoolMaxConcurrent
	}
	return p.MaxConcurrent
}

// EffectiveHealthInterval returns the probe interval for a leaf pool.
func EffectiveHealthInterval(p ProxyPool) time.Duration {
	sec := p.HealthIntervalSeconds
	if sec <= 0 {
		sec = DefaultHealthIntervalSeconds
	}
	return time.Duration(sec) * time.Second
}

// EffectiveMemberWeight returns a normalized positive integer weight (1..100).
func EffectiveMemberWeight(m ProxyPoolMember) int {
	if m.Weight <= 0 {
		return 1
	}
	return m.Weight
}

// ValidateProxyPool checks pool fields before persistence.
func ValidateProxyPool(p ProxyPool) error {
	if !validProxyID(p.ID) {
		return fmt.Errorf("pool id is invalid")
	}
	if strings.TrimSpace(p.Name) == "" || len(p.Name) > 120 {
		return fmt.Errorf("pool name must contain 1 to 120 characters")
	}
	if len(p.Endpoint) > 2048 || len(p.NoProxy) > 4096 || len(p.Token) > 8192 || len(p.AllowedOrigins) > 128 {
		return fmt.Errorf("pool field exceeds its size limit")
	}
	switch p.Kind {
	case PoolKindGroup:
		if p.Endpoint != "" || p.NoProxy != "" || p.Token != "" || len(p.AllowedOrigins) > 0 {
			return fmt.Errorf("group pool cannot hold endpoint credentials or URLs")
		}
		if p.TimeoutMS != 0 || p.MaxRetries != nil || p.MaxConcurrent != 0 || p.HealthIntervalSeconds != 0 {
			return fmt.Errorf("group pool cannot hold leaf timeout, retry, concurrency, or health interval settings")
		}
		if !ValidPoolStrategy(p.Strategy) {
			return fmt.Errorf("unknown proxy pool strategy %q", p.Strategy)
		}
		if p.StickyWindowMinutes < 0 || p.StickyWindowMinutes > 1440 {
			return fmt.Errorf("sticky window must be between 1 and 1440 minutes")
		}
		if len(p.Members) > 256 {
			return fmt.Errorf("group pool cannot exceed 256 members")
		}
		memberIDs := make(map[string]bool, len(p.Members))
		memberPools := make(map[string]bool, len(p.Members))
		for _, m := range p.Members {
			if !validProxyID(m.ID) {
				return fmt.Errorf("group member id is invalid")
			}
			if !validProxyID(m.PoolID) {
				return fmt.Errorf("group member pool id is invalid")
			}
			if m.PoolID == p.ID {
				return fmt.Errorf("group pool cannot reference itself")
			}
			if m.Weight < 0 || m.Weight > 100 {
				return fmt.Errorf("group member weight must be between 1 and 100")
			}
			if memberIDs[m.ID] {
				return fmt.Errorf("duplicate group member id %q", m.ID)
			}
			memberIDs[m.ID] = true
			if memberPools[m.PoolID] {
				return fmt.Errorf("duplicate group member pool %q", m.PoolID)
			}
			memberPools[m.PoolID] = true
		}
		return nil
	case "http":
		if !strings.HasPrefix(p.Endpoint, ProxyRefPrefix) || len(p.Endpoint) == 1 {
			return fmt.Errorf("HTTP pool endpoint must reference a saved proxy")
		}
	case "cloudflare", "deno", "netlify", "vercel":
		u, err := url.Parse(p.Endpoint)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
			return fmt.Errorf("relay endpoint must be an HTTPS URL without credentials, query or fragment")
		}
		for _, origin := range p.AllowedOrigins {
			o, err := url.Parse(origin)
			if err != nil || o.Scheme != "https" || o.Host == "" || o.User != nil || o.Path != "" && o.Path != "/" || o.RawQuery != "" || o.Fragment != "" {
				return fmt.Errorf("allowed origins must be HTTPS origins")
			}
		}
	default:
		return fmt.Errorf("unknown proxy pool kind %q", p.Kind)
	}
	if p.Strategy != "" || p.StickyWindowMinutes != 0 || len(p.Members) > 0 {
		return fmt.Errorf("endpoint pool cannot hold group strategy or members")
	}
	if p.TimeoutMS != 0 && (p.TimeoutMS < 1000 || p.TimeoutMS > 120000) {
		return fmt.Errorf("pool timeout must be between 1000 and 120000 ms")
	}
	if p.MaxRetries != nil && (*p.MaxRetries < 0 || *p.MaxRetries > 7) {
		return fmt.Errorf("pool max retries must be between 0 and 7")
	}
	if p.MaxConcurrent != 0 && (p.MaxConcurrent < 1 || p.MaxConcurrent > 1024) {
		return fmt.Errorf("pool max concurrency must be between 1 and 1024")
	}
	if p.HealthIntervalSeconds != 0 && (p.HealthIntervalSeconds < 15 || p.HealthIntervalSeconds > 3600) {
		return fmt.Errorf("pool health interval must be between 15 and 3600 seconds")
	}
	return nil
}

func checkProxyPools(pools []ProxyPool) error {
	ids, names := map[string]bool{}, map[string]bool{}
	byID := make(map[string]ProxyPool, len(pools))
	for _, p := range pools {
		if err := ValidateProxyPool(p); err != nil {
			return err
		}
		if ids[p.ID] {
			return fmt.Errorf("two proxy pools have id %q", p.ID)
		}
		ids[p.ID] = true
		byID[p.ID] = p
		name := strings.ToLower(strings.TrimSpace(p.Name))
		if names[name] {
			return fmt.Errorf("two proxy pools are named %q", p.Name)
		}
		names[name] = true
	}
	for _, p := range pools {
		if p.Kind != PoolKindGroup {
			continue
		}
		for _, m := range p.Members {
			leaf, ok := byID[m.PoolID]
			if !ok {
				return fmt.Errorf("group %q references missing pool %q", p.Name, m.PoolID)
			}
			if leaf.Kind == PoolKindGroup {
				return fmt.Errorf("group %q cannot reference nested group %q", p.Name, leaf.Name)
			}
		}
	}
	return nil
}

// ProxyPoolsStrict reads the pool list without treating unreadable settings
// as an empty policy.
func ProxyPoolsStrict() ([]ProxyPool, error) {
	s, err := LoadChecked()
	if err != nil {
		return nil, err
	}
	return slices.Clone(s.ProxyPools), nil
}

// SaveProxyPools atomically replaces the pool list through the settings
// writer. Callers use this mutation convention until transactional helpers
// are needed: LoadChecked, modify the returned Settings, then Save.
func SaveProxyPools(pools []ProxyPool) error {
	for _, p := range pools {
		if err := ValidateProxyPool(p); err != nil {
			return err
		}
	}
	s, err := LoadChecked()
	if err != nil {
		return err
	}
	s.ProxyPools = slices.Clone(pools)
	return Save(s)
}

// PortableProxyPools omits health results and, without keys, relay tokens.
func PortableProxyPools(pools []ProxyPool, keys bool) []ProxyPool {
	out := slices.Clone(pools)
	for i := range out {
		out[i].TestedAt, out[i].TestStatus, out[i].TestLatencyMS = 0, "", 0
		if !keys {
			out[i].Token = ""
		}
	}
	return out
}

// MergeProxyPools merges definitions by stable ID, retaining local tokens
// when the incoming bundle omits them. Pools absent from the incoming list
// remain, so a partial/older bundle cannot remove referenced policies.
func MergeProxyPools(cur, incoming []ProxyPool, keys bool) []ProxyPool {
	out := slices.Clone(cur)
	for _, n := range incoming {
		if i := slices.IndexFunc(out, func(p ProxyPool) bool { return p.ID == n.ID }); i >= 0 {
			old := out[i]
			if n.Token == "" || !keys {
				n.Token = old.Token
			}
			if n.Endpoint == old.Endpoint && n.Token == old.Token {
				n.TestedAt, n.TestStatus, n.TestLatencyMS = old.TestedAt, old.TestStatus, old.TestLatencyMS
			} else {
				n.TestedAt, n.TestStatus, n.TestLatencyMS = 0, "", 0
			}
			out[i] = n
		} else {
			if !keys {
				n.Token = ""
			}
			n.TestedAt, n.TestStatus, n.TestLatencyMS = 0, "", 0
			out = append(out, n)
		}
	}
	return out
}

// RestoreProxyPools merges portable pool definitions into local settings.
func RestoreProxyPools(in []ProxyPool, keys bool) error {
	s, err := LoadChecked()
	if err != nil {
		return err
	}
	s.ProxyPools = MergeProxyPools(s.ProxyPools, in, keys)
	return Save(s)
}
