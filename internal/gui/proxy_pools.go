package gui

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yetone/magpie/internal/netproxy"
	"github.com/yetone/magpie/internal/pooldeploy"
	"github.com/yetone/magpie/internal/provider"
	"github.com/yetone/magpie/internal/settings"
)

type proxyPoolMemberJSON struct {
	ID           string `json:"id"`
	PoolID       string `json:"poolID"`
	Name         string `json:"name,omitempty"`
	Kind         string `json:"kind,omitempty"`
	Endpoint     string `json:"endpoint,omitempty"`
	Enabled      bool   `json:"enabled"`
	Weight       int    `json:"weight"`
	HealthStatus string `json:"healthStatus"`
	TestedAt     int64  `json:"testedAt,omitempty"`
	LatencyMS    int64  `json:"latencyMS,omitempty"`
	Error        string `json:"error,omitempty"`
	Attempts     int64  `json:"attempts"`
	Success      int64  `json:"success"`
	Failure      int64  `json:"failure"`
	InFlight     int64  `json:"inFlight"`
	SuccessRate  *int   `json:"successRate,omitempty"`
	AvgLatencyMS int64  `json:"avgLatencyMS,omitempty"`
}

type proxyPoolJSON struct {
	ID                    string                `json:"id"`
	Name                  string                `json:"name"`
	Kind                  string                `json:"kind"`
	Endpoint              string                `json:"endpoint"`
	NoProxy               string                `json:"noProxy,omitempty"`
	Enabled               bool                  `json:"enabled"`
	AllowedOrigins        []string              `json:"allowedOrigins,omitempty"`
	HasToken              bool                  `json:"hasToken"`
	TestedAt              int64                 `json:"testedAt,omitempty"`
	TestOK                *bool                 `json:"testOK,omitempty"`
	TestLatencyMS         int64                 `json:"testLatencyMS,omitempty"`
	HealthStatus          string                `json:"healthStatus"`
	UsageCount            int                   `json:"usageCount"`
	Uses                  []string              `json:"uses,omitempty"`
	Strategy              string                `json:"strategy,omitempty"`
	StickyWindowMinutes   int                   `json:"stickyWindowMinutes,omitempty"`
	Members               []proxyPoolMemberJSON `json:"members,omitempty"`
	MemberCount           int                   `json:"memberCount,omitempty"`
	HealthyCount          int                   `json:"healthyCount,omitempty"`
	TimeoutMS             int                   `json:"timeoutMS,omitempty"`
	MaxRetries            *int                  `json:"maxRetries,omitempty"`
	MaxConcurrent         int                   `json:"maxConcurrent,omitempty"`
	HealthIntervalSeconds int                   `json:"healthIntervalSeconds,omitempty"`
	Attempts              int64                 `json:"attempts"`
	InFlight              int64                 `json:"inFlight"`
	SuccessRate           *int                  `json:"successRate,omitempty"`
	AvgLatencyMS          int64                 `json:"avgLatencyMS,omitempty"`
	StatsSinceRestart     bool                  `json:"statsSinceRestart"`
}

func failProxyPoolStorage(rw http.ResponseWriter) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusInternalServerError)
	_ = json.NewEncoder(rw).Encode(map[string]string{"error": "proxy pool storage is unavailable"})
}

func deriveStats(st netproxy.MemberStats) (*int, int64) {
	var rate *int
	done := st.Success + st.Failure
	if done > 0 {
		v := int((st.Success * 100) / done)
		rate = &v
	}
	var avg int64
	if st.LatencyCount > 0 {
		avg = st.LatencySumMS / st.LatencyCount
	}
	return rate, avg
}

func proxyPoolView(s settings.Settings, p settings.ProxyPool) (proxyPoolJSON, error) {
	uses, err := provider.ProxyPoolUses(p.ID)
	if err != nil {
		return proxyPoolJSON{}, err
	}
	byID := make(map[string]settings.ProxyPool, len(s.ProxyPools))
	for _, item := range s.ProxyPools {
		byID[item.ID] = item
	}
	var testOK *bool
	if p.TestedAt != 0 {
		ok := p.TestStatus == "ok"
		testOK = &ok
	}
	row := proxyPoolJSON{
		ID: p.ID, Name: p.Name, Kind: p.Kind, Endpoint: p.Endpoint,
		NoProxy: p.NoProxy, Enabled: p.Enabled, AllowedOrigins: slices.Clone(p.AllowedOrigins),
		HasToken: p.Token != "", TestedAt: p.TestedAt, TestOK: testOK,
		TestLatencyMS: p.TestLatencyMS, UsageCount: len(uses), Uses: uses,
		Strategy: p.Strategy, StickyWindowMinutes: p.StickyWindowMinutes,
		TimeoutMS: p.TimeoutMS, MaxRetries: p.MaxRetries, MaxConcurrent: p.MaxConcurrent,
		HealthIntervalSeconds: p.HealthIntervalSeconds, StatsSinceRestart: true,
	}
	if p.Kind != settings.PoolKindGroup {
		rh := netproxy.LeafHealthOf(p.ID)
		row.HealthStatus = string(rh.Status)
		if rh.TestedAt > row.TestedAt {
			row.TestedAt = rh.TestedAt
			row.TestLatencyMS = rh.LatencyMS
			ok := rh.Status == netproxy.PoolHealthHealthy
			row.TestOK = &ok
		}
		st := netproxy.LeafStatsOf(p.ID)
		row.Attempts, row.InFlight = st.Attempts, st.InFlight
		row.SuccessRate, row.AvgLatencyMS = deriveStats(st)
		return row, nil
	}

	row.Strategy = settings.EffectiveStrategy(p)
	row.MemberCount = len(p.Members)
	var totalSt netproxy.MemberStats
	var latSum, latCount int64
	allHealthy, anyHealthy := len(p.Members) > 0, false
	for _, m := range p.Members {
		leaf, hasLeaf := byID[m.PoolID]
		lh := netproxy.LeafHealthOf(m.PoolID)
		if lh.Status == netproxy.PoolHealthHealthy {
			anyHealthy = true
			if m.Enabled {
				row.HealthyCount++
			}
		} else if lh.Status == netproxy.PoolHealthDead {
			allHealthy = false
		} else {
			allHealthy = false
		}
		if lh.TestedAt > row.TestedAt {
			row.TestedAt = lh.TestedAt
		}
		st := netproxy.MemberStatsOf(p.ID, m.ID)
		totalSt.Attempts += st.Attempts
		totalSt.Success += st.Success
		totalSt.Failure += st.Failure
		totalSt.InFlight += st.InFlight
		totalSt.LatencySumMS += st.LatencySumMS
		totalSt.LatencyCount += st.LatencyCount
		if lh.Status == netproxy.PoolHealthHealthy && lh.LatencyMS > 0 {
			latSum += lh.LatencyMS
			latCount++
		}
		rate, avg := deriveStats(st)
		mj := proxyPoolMemberJSON{
			ID: m.ID, PoolID: m.PoolID, Enabled: m.Enabled, Weight: settings.EffectiveMemberWeight(m),
			HealthStatus: string(lh.Status), TestedAt: lh.TestedAt, LatencyMS: lh.LatencyMS, Error: lh.Error,
			Attempts: st.Attempts, Success: st.Success, Failure: st.Failure, InFlight: st.InFlight,
			SuccessRate: rate, AvgLatencyMS: avg,
		}
		if hasLeaf {
			mj.Name, mj.Kind, mj.Endpoint = leaf.Name, leaf.Kind, leaf.Endpoint
		}
		row.Members = append(row.Members, mj)
	}
	if len(p.Members) == 0 {
		row.HealthStatus = string(netproxy.PoolHealthUnknown)
	} else if allHealthy {
		row.HealthStatus = string(netproxy.PoolHealthHealthy)
	} else if !anyHealthy && row.HealthyCount == 0 {
		hasUnknown := slices.ContainsFunc(row.Members, func(m proxyPoolMemberJSON) bool { return m.HealthStatus == string(netproxy.PoolHealthUnknown) })
		if hasUnknown {
			row.HealthStatus = string(netproxy.PoolHealthUnknown)
		} else {
			row.HealthStatus = string(netproxy.PoolHealthDead)
		}
	} else {
		row.HealthStatus = "partial"
	}
	if latCount > 0 && row.TestLatencyMS == 0 {
		row.TestLatencyMS = latSum / latCount
	}
	row.Attempts, row.InFlight = totalSt.Attempts, totalSt.InFlight
	row.SuccessRate, row.AvgLatencyMS = deriveStats(totalSt)
	return row, nil
}

func handleProxyPools(rw http.ResponseWriter, r *http.Request) {
	s, err := settings.LoadChecked()
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	active := r.URL.Query().Get("active")
	if enabledQ := r.URL.Query().Get("enabled"); enabledQ != "" {
		active = enabledQ
	}
	if active != "" && active != "true" && active != "false" {
		fail(rw, errors.New("active must be true or false"))
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	kindQ := strings.TrimSpace(r.URL.Query().Get("kind"))
	healthQ := strings.TrimSpace(r.URL.Query().Get("health"))
	rows := make([]proxyPoolJSON, 0, len(s.ProxyPools))
	for _, p := range s.ProxyPools {
		if active == "true" && !p.Enabled || active == "false" && p.Enabled {
			continue
		}
		if kindQ != "" && p.Kind != kindQ {
			continue
		}
		row, err := proxyPoolView(s, p)
		if err != nil {
			failProxyPoolStorage(rw)
			return
		}
		if healthQ != "" && row.HealthStatus != healthQ {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(row.Name), q) && !strings.Contains(strings.ToLower(row.Endpoint), q) && !strings.Contains(strings.ToLower(row.Kind), q) && !strings.Contains(strings.ToLower(row.Strategy), q) {
			continue
		}
		rows = append(rows, row)
	}
	sortKey := r.URL.Query().Get("sort")
	desc := strings.EqualFold(r.URL.Query().Get("order"), "desc")
	if sortKey != "" {
		slices.SortStableFunc(rows, func(a, b proxyPoolJSON) int {
			var c int
			switch sortKey {
			case "name":
				c = cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
			case "kind":
				c = cmp.Compare(a.Kind, b.Kind)
			case "health":
				c = cmp.Compare(a.HealthStatus, b.HealthStatus)
			case "latency":
				c = cmp.Compare(a.TestLatencyMS, b.TestLatencyMS)
			case "attempts":
				c = cmp.Compare(a.Attempts, b.Attempts)
			case "successRate":
				ra, rb := -1, -1
				if a.SuccessRate != nil {
					ra = *a.SuccessRate
				}
				if b.SuccessRate != nil {
					rb = *b.SuccessRate
				}
				c = cmp.Compare(ra, rb)
			}
			if desc {
				return -c
			}
			return c
		})
	}
	writeJSON(rw, map[string]any{"pools": rows, "statsSinceRestart": true})
}

type proxyPoolInput struct {
	Name                  *string                     `json:"name"`
	Kind                  *string                     `json:"kind"`
	Endpoint              *string                     `json:"endpoint"`
	NoProxy               *string                     `json:"noProxy"`
	Token                 *string                     `json:"token"`
	Enabled               *bool                       `json:"enabled"`
	AllowedOrigins        *[]string                   `json:"allowedOrigins"`
	Strategy              *string                     `json:"strategy"`
	StickyWindowMinutes   *int                        `json:"stickyWindowMinutes"`
	Members               *[]settings.ProxyPoolMember `json:"members"`
	TimeoutMS             *int                        `json:"timeoutMS"`
	MaxRetries            *int                        `json:"maxRetries"`
	MaxConcurrent         *int                        `json:"maxConcurrent"`
	HealthIntervalSeconds *int                        `json:"healthIntervalSeconds"`
}

func decodeProxyPoolInput(r *http.Request) (proxyPoolInput, error) {
	var in proxyPoolInput
	data, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	if err != nil {
		return in, err
	}
	if len(data) > 1<<20 {
		return in, errors.New("request body exceeds 1 MiB")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return in, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return in, errors.New("request must contain one JSON object")
		}
		return in, err
	}
	return in, nil
}

func applyProxyPoolInput(p *settings.ProxyPool, in proxyPoolInput, create bool) {
	if in.Name != nil {
		p.Name = *in.Name
	}
	if in.Kind != nil {
		p.Kind = *in.Kind
	}
	if in.Endpoint != nil {
		p.Endpoint = strings.TrimSpace(*in.Endpoint)
	}
	if in.NoProxy != nil {
		p.NoProxy = *in.NoProxy
	}
	if in.Enabled != nil {
		p.Enabled = *in.Enabled
	}
	if in.Token != nil && strings.TrimSpace(*in.Token) != "" {
		p.Token = *in.Token
	}
	if in.AllowedOrigins != nil {
		p.AllowedOrigins = slices.Clone(*in.AllowedOrigins)
	}
	if in.Strategy != nil {
		p.Strategy = strings.TrimSpace(*in.Strategy)
	}
	if in.StickyWindowMinutes != nil {
		p.StickyWindowMinutes = *in.StickyWindowMinutes
	}
	if in.Members != nil {
		members := make([]settings.ProxyPoolMember, 0, len(*in.Members))
		for _, m := range *in.Members {
			if strings.TrimSpace(m.ID) == "" {
				m.ID = settings.NewProxyPoolID()
			}
			if m.Weight == 0 {
				m.Weight = 1
			}
			members = append(members, m)
		}
		p.Members = members
	}
	if in.TimeoutMS != nil {
		p.TimeoutMS = *in.TimeoutMS
	}
	if in.MaxRetries != nil {
		v := *in.MaxRetries
		p.MaxRetries = &v
	}
	if in.MaxConcurrent != nil {
		p.MaxConcurrent = *in.MaxConcurrent
	}
	if in.HealthIntervalSeconds != nil {
		p.HealthIntervalSeconds = *in.HealthIntervalSeconds
	}
	if create && p.ID == "" {
		p.ID = settings.NewProxyPoolID()
	}
}

func validateManagedProxyPool(s settings.Settings, p settings.ProxyPool) error {
	if err := settings.ValidateProxyPool(p); err != nil {
		return err
	}
	if p.Kind == settings.PoolKindGroup {
		byID := make(map[string]settings.ProxyPool, len(s.ProxyPools))
		for _, existing := range s.ProxyPools {
			byID[existing.ID] = existing
		}
		for _, m := range p.Members {
			leaf, ok := byID[m.PoolID]
			if !ok {
				return fmt.Errorf("group references missing pool %q", m.PoolID)
			}
			if leaf.Kind == settings.PoolKindGroup {
				return fmt.Errorf("group cannot reference nested group %q", leaf.Name)
			}
		}
		return nil
	}
	if p.Kind == "http" {
		id := settings.ProxyID(p.Endpoint)
		for _, saved := range s.Proxies {
			if saved.ID == id {
				return nil
			}
		}
		return errors.New("HTTP pool must reference an existing saved proxy")
	}
	return pooldeploy.ValidateRelayRegistration(p.Kind, p.Endpoint, p.AllowedOrigins, p.Token)
}

func handleProxyPoolCreate(rw http.ResponseWriter, r *http.Request) {
	in, err := decodeProxyPoolInput(r)
	if err != nil {
		fail(rw, err)
		return
	}
	s, err := settings.LoadChecked()
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	p := settings.ProxyPool{}
	applyProxyPoolInput(&p, in, true)
	if err := validateManagedProxyPool(s, p); err != nil {
		fail(rw, err)
		return
	}
	for _, old := range s.ProxyPools {
		if old.ID == p.ID {
			fail(rw, errors.New("proxy pool ID already exists"))
			return
		}
		if strings.EqualFold(strings.TrimSpace(old.Name), strings.TrimSpace(p.Name)) {
			fail(rw, errors.New("a proxy pool with this name already exists"))
			return
		}
	}
	s.ProxyPools = append(s.ProxyPools, p)
	if err := settings.Save(s); err != nil {
		failProxyPoolStorage(rw)
		return
	}
	row, err := proxyPoolView(s, p)
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	rw.WriteHeader(http.StatusCreated)
	writeJSON(rw, row)
}

func poolByID(pools []settings.ProxyPool, id string) int {
	return slices.IndexFunc(pools, func(p settings.ProxyPool) bool { return p.ID == id })
}

func handleProxyPoolGet(rw http.ResponseWriter, r *http.Request) {
	s, err := settings.LoadChecked()
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	i := poolByID(s.ProxyPools, r.PathValue("id"))
	if i < 0 {
		http.NotFound(rw, r)
		return
	}
	row, err := proxyPoolView(s, s.ProxyPools[i])
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	writeJSON(rw, row)
}

func handleProxyPoolUpdate(rw http.ResponseWriter, r *http.Request) {
	in, err := decodeProxyPoolInput(r)
	if err != nil {
		fail(rw, err)
		return
	}
	s, err := settings.LoadChecked()
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	i := poolByID(s.ProxyPools, r.PathValue("id"))
	if i < 0 {
		http.NotFound(rw, r)
		return
	}
	p := s.ProxyPools[i]
	oldEndpoint, oldKind, oldToken, oldOrigins := p.Endpoint, p.Kind, p.Token, slices.Clone(p.AllowedOrigins)
	applyProxyPoolInput(&p, in, false)
	if p.Endpoint != oldEndpoint || p.Kind != oldKind || p.Token != oldToken || !slices.Equal(p.AllowedOrigins, oldOrigins) {
		p.TestedAt, p.TestStatus, p.TestLatencyMS = 0, "", 0
	}
	if p.Token == "" {
		p.Token = oldToken
	}
	if err := validateManagedProxyPool(s, p); err != nil {
		fail(rw, err)
		return
	}
	for j, old := range s.ProxyPools {
		if j != i && strings.EqualFold(strings.TrimSpace(old.Name), strings.TrimSpace(p.Name)) {
			fail(rw, errors.New("a proxy pool with this name already exists"))
			return
		}
	}
	s.ProxyPools[i] = p
	if err := settings.Save(s); err != nil {
		failProxyPoolStorage(rw)
		return
	}
	if p.Endpoint != oldEndpoint || p.Kind != oldKind || p.Token != oldToken {
		netproxy.ClosePool(p.ID)
	}
	row, err := proxyPoolView(s, p)
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	writeJSON(rw, row)
}

func proxyPoolGroupUses(s settings.Settings, leafID string) []string {
	var groups []string
	for _, p := range s.ProxyPools {
		if p.Kind != settings.PoolKindGroup {
			continue
		}
		if slices.ContainsFunc(p.Members, func(m settings.ProxyPoolMember) bool { return m.PoolID == leafID }) {
			groups = append(groups, "Group: "+p.Name)
		}
	}
	return groups
}

func handleProxyPoolDelete(rw http.ResponseWriter, r *http.Request) {
	s, err := settings.LoadChecked()
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	id := r.PathValue("id")
	i := poolByID(s.ProxyPools, id)
	if i < 0 {
		http.NotFound(rw, r)
		return
	}
	uses, err := provider.ProxyPoolUses(id)
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	uses = append(uses, proxyPoolGroupUses(s, id)...)
	if len(uses) != 0 {
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(rw).Encode(map[string]any{"error": "proxy pool is in use", "usageCount": len(uses), "uses": uses})
		return
	}
	s.ProxyPools = slices.Delete(s.ProxyPools, i, i+1)
	if err := settings.Save(s); err != nil {
		failProxyPoolStorage(rw)
		return
	}
	netproxy.ClosePool(id)
	netproxy.ClearPoolRuntime(id)
	rw.WriteHeader(http.StatusNoContent)
}

var proxyPoolProbe = probeProxyPool
var proxyRelayProbeClient = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}}

func probeProxyPool(ctx context.Context, p settings.ProxyPool) (time.Duration, error) {
	if p.Kind != "http" {
		if strings.TrimSpace(p.Token) == "" {
			return 0, errors.New("relay token is missing")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, p.Endpoint, nil)
		if err != nil {
			return 0, errors.New("relay endpoint is invalid")
		}
		if p.Kind == "cloudflare" || p.Kind == "vercel" {
			req.Header.Set("x-relay-auth", p.Token)
		} else {
			req.Header.Set("X-Magpie-Relay-Token", p.Token)
		}
		req.Header.Set("User-Agent", "Magpie-ProxyPool/1")
		start := time.Now()
		resp, err := proxyRelayProbeClient.Do(req)
		latency := time.Since(start)
		if err != nil {
			return latency, fmt.Errorf("relay health request failed: %s", redactProxyErr(err.Error()))
		}
		defer resp.Body.Close()
		okStatus := resp.StatusCode == http.StatusNoContent || ((p.Kind == "cloudflare" || p.Kind == "vercel") && resp.StatusCode == http.StatusBadRequest)
		if !okStatus {
			return latency, fmt.Errorf("relay health check returned HTTP %d, expected 204", resp.StatusCode)
		}
		return latency, nil
	}
	addr, ok := settings.ResolveProxy(p.Endpoint)
	if !ok {
		return 0, errors.New("saved proxy is unavailable")
	}
	client := &http.Client{Transport: netproxy.Dispatch(&http.Transport{}), Timeout: 10 * time.Second}
	start := time.Now()
	// A Test is magpie's own probe, not provider traffic, so it is not metered.
	req, err := http.NewRequestWithContext(netproxy.WithoutMeter(netproxy.With(ctx, addr)), http.MethodHead, "https://www.google.com/generate_204", nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return time.Since(start), err
	}
	defer resp.Body.Close()
	return time.Since(start), nil
}

type memberTestOutcome struct {
	MemberID  string `json:"memberID,omitempty"`
	PoolID    string `json:"poolID"`
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latencyMS,omitempty"`
	Error     string `json:"error,omitempty"`
}

func testMembersBounded(ctx context.Context, s settings.Settings, members []settings.ProxyPoolMember) []memberTestOutcome {
	byID := make(map[string]settings.ProxyPool, len(s.ProxyPools))
	for _, p := range s.ProxyPools {
		byID[p.ID] = p
	}
	results := make([]memberTestOutcome, len(members))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for idx, m := range members {
		leaf, ok := byID[m.PoolID]
		if !ok {
			results[idx] = memberTestOutcome{MemberID: m.ID, PoolID: m.PoolID, OK: false, Error: "member leaf pool is missing"}
			continue
		}
		wg.Add(1)
		go func(i int, mem settings.ProxyPoolMember, p settings.ProxyPool) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			probeCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()
			lat, probeErr := proxyPoolProbe(probeCtx, p)
			netproxy.RecordLeafProbe(p.ID, 0, lat, probeErr)
			out := memberTestOutcome{MemberID: mem.ID, PoolID: p.ID, OK: probeErr == nil, LatencyMS: lat.Milliseconds()}
			if probeErr != nil {
				out.Error = redactProxyErr(probeErr.Error())
			}
			results[i] = out
		}(idx, m, leaf)
	}
	wg.Wait()
	return results
}

func handleProxyPoolTest(rw http.ResponseWriter, r *http.Request) {
	s, err := settings.LoadChecked()
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	i := poolByID(s.ProxyPools, r.PathValue("id"))
	if i < 0 {
		http.NotFound(rw, r)
		return
	}
	p := s.ProxyPools[i]
	if p.Kind == settings.PoolKindGroup {
		var enabled []settings.ProxyPoolMember
		for _, m := range p.Members {
			if m.Enabled {
				enabled = append(enabled, m)
			}
		}
		outcomes := testMembersBounded(r.Context(), s, enabled)
		allOK := len(outcomes) > 0
		var latSum, okCount int64
		for _, o := range outcomes {
			if o.OK {
				okCount++
				latSum += o.LatencyMS
			} else {
				allOK = false
			}
		}
		var avgLat int64
		if okCount > 0 {
			avgLat = latSum / okCount
		}
		latest, err := settings.LoadChecked()
		if err != nil {
			failProxyPoolStorage(rw)
			return
		}
		current := poolByID(latest.ProxyPools, p.ID)
		if current < 0 {
			rw.WriteHeader(http.StatusConflict)
			return
		}
		gp := latest.ProxyPools[current]
		gp.TestedAt, gp.TestLatencyMS = time.Now().UnixMilli(), avgLat
		if allOK {
			gp.TestStatus = "ok"
		} else {
			gp.TestStatus = "error"
		}
		latest.ProxyPools[current] = gp
		if err := settings.Save(latest); err != nil {
			failProxyPoolStorage(rw)
			return
		}
		writeJSON(rw, map[string]any{"testedAt": gp.TestedAt, "testOK": allOK, "testLatencyMS": gp.TestLatencyMS, "members": outcomes})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	latency, probeErr := proxyPoolProbe(ctx, p)
	ok := probeErr == nil
	netproxy.RecordLeafProbe(p.ID, 0, latency, probeErr)
	latest, err := settings.LoadChecked()
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	current := poolByID(latest.ProxyPools, p.ID)
	if current < 0 || latest.ProxyPools[current].Kind != p.Kind || latest.ProxyPools[current].Endpoint != p.Endpoint {
		rw.WriteHeader(http.StatusConflict)
		return
	}
	p = latest.ProxyPools[current]
	p.TestedAt, p.TestStatus, p.TestLatencyMS = time.Now().UnixMilli(), "error", latency.Milliseconds()
	if ok {
		p.TestStatus = "ok"
	}
	latest.ProxyPools[current] = p
	if err := settings.Save(latest); err != nil {
		failProxyPoolStorage(rw)
		return
	}
	result := map[string]any{"testedAt": p.TestedAt, "testOK": ok, "testLatencyMS": p.TestLatencyMS}
	if probeErr != nil {
		result["error"] = redactProxyErr(probeErr.Error())
	}
	writeJSON(rw, result)
}

func handleProxyPoolMemberAdd(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		PoolID  string `json:"poolID"`
		Enabled *bool  `json:"enabled"`
		Weight  int    `json:"weight"`
	}
	if err := decodeStrictJSON(r, &in); err != nil {
		fail(rw, err)
		return
	}
	s, err := settings.LoadChecked()
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	gi := poolByID(s.ProxyPools, r.PathValue("groupID"))
	if gi < 0 || s.ProxyPools[gi].Kind != settings.PoolKindGroup {
		http.NotFound(rw, r)
		return
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	weight := in.Weight
	if weight == 0 {
		weight = 1
	}
	m := settings.ProxyPoolMember{ID: settings.NewProxyPoolID(), PoolID: strings.TrimSpace(in.PoolID), Enabled: enabled, Weight: weight}
	g := s.ProxyPools[gi]
	g.Members = append(slices.Clone(g.Members), m)
	if err := validateManagedProxyPool(s, g); err != nil {
		fail(rw, err)
		return
	}
	s.ProxyPools[gi] = g
	if err := settings.Save(s); err != nil {
		failProxyPoolStorage(rw)
		return
	}
	row, err := proxyPoolView(s, g)
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	rw.WriteHeader(http.StatusCreated)
	writeJSON(rw, row)
}

func handleProxyPoolMemberUpdate(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled *bool `json:"enabled"`
		Weight  *int  `json:"weight"`
	}
	if err := decodeStrictJSON(r, &in); err != nil {
		fail(rw, err)
		return
	}
	s, err := settings.LoadChecked()
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	gi := poolByID(s.ProxyPools, r.PathValue("groupID"))
	if gi < 0 || s.ProxyPools[gi].Kind != settings.PoolKindGroup {
		http.NotFound(rw, r)
		return
	}
	g := s.ProxyPools[gi]
	g.Members = slices.Clone(g.Members)
	mi := slices.IndexFunc(g.Members, func(m settings.ProxyPoolMember) bool { return m.ID == r.PathValue("memberID") })
	if mi < 0 {
		http.NotFound(rw, r)
		return
	}
	if in.Enabled != nil {
		g.Members[mi].Enabled = *in.Enabled
	}
	if in.Weight != nil {
		g.Members[mi].Weight = *in.Weight
	}
	if err := validateManagedProxyPool(s, g); err != nil {
		fail(rw, err)
		return
	}
	s.ProxyPools[gi] = g
	if err := settings.Save(s); err != nil {
		failProxyPoolStorage(rw)
		return
	}
	row, err := proxyPoolView(s, g)
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	writeJSON(rw, row)
}

func handleProxyPoolMemberDelete(rw http.ResponseWriter, r *http.Request) {
	s, err := settings.LoadChecked()
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	gi := poolByID(s.ProxyPools, r.PathValue("groupID"))
	if gi < 0 || s.ProxyPools[gi].Kind != settings.PoolKindGroup {
		http.NotFound(rw, r)
		return
	}
	g := s.ProxyPools[gi]
	mi := slices.IndexFunc(g.Members, func(m settings.ProxyPoolMember) bool { return m.ID == r.PathValue("memberID") })
	if mi < 0 {
		http.NotFound(rw, r)
		return
	}
	g.Members = slices.Delete(slices.Clone(g.Members), mi, mi+1)
	s.ProxyPools[gi] = g
	if err := settings.Save(s); err != nil {
		failProxyPoolStorage(rw)
		return
	}
	rw.WriteHeader(http.StatusNoContent)
}

func decodeStrictJSON(r *http.Request, dst any) error {
	data, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	if err != nil {
		return err
	}
	if len(data) > 1<<20 {
		return errors.New("request body exceeds 1 MiB")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("request must contain one JSON object")
		}
		return err
	}
	return nil
}

func redactImportLine(line string) string {
	if u, err := url.Parse(strings.TrimSpace(line)); err == nil && u.User != nil {
		u.User = url.User("redacted")
		return u.String()
	}
	return "line"
}

func handleProxyPoolImport(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		GroupName string   `json:"groupName"`
		Strategy  string   `json:"strategy"`
		Lines     []string `json:"lines"`
	}
	if err := decodeStrictJSON(r, &in); err != nil {
		fail(rw, err)
		return
	}
	groupName := strings.TrimSpace(in.GroupName)
	if groupName == "" || len(groupName) > 120 {
		fail(rw, errors.New("group name must contain 1 to 120 characters"))
		return
	}
	if !settings.ValidPoolStrategy(in.Strategy) {
		fail(rw, fmt.Errorf("unknown proxy pool strategy %q", in.Strategy))
		return
	}
	var rawLines []string
	for _, l := range in.Lines {
		if t := strings.TrimSpace(l); t != "" {
			rawLines = append(rawLines, t)
		}
	}
	if len(rawLines) == 0 || len(rawLines) > 256 {
		fail(rw, errors.New("provide between 1 and 256 proxy URLs"))
		return
	}

	s, err := settings.LoadChecked()
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	for _, old := range s.ProxyPools {
		if strings.EqualFold(strings.TrimSpace(old.Name), groupName) {
			fail(rw, errors.New("a proxy pool with this name already exists"))
			return
		}
	}

	var newProxies []settings.NamedProxy
	var newLeaves []settings.ProxyPool
	var members []settings.ProxyPoolMember
	for idx, line := range rawLines {
		parsed, err := netproxy.Parse(line)
		if err != nil || parsed == nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https" && parsed.Scheme != "socks5" && parsed.Scheme != "socks5h") {
			fail(rw, fmt.Errorf("line %d (%s): invalid proxy URL", idx+1, redactImportLine(line)))
			return
		}
		pxID := settings.NewProxyID()
		leafID := settings.NewProxyPoolID()
		label := fmt.Sprintf("%s-%d", groupName, idx+1)
		if len(label) > 120 {
			label = label[:120]
		}
		newProxies = append(newProxies, settings.NamedProxy{ID: pxID, Name: label, URL: line})
		newLeaves = append(newLeaves, settings.ProxyPool{
			ID:       leafID,
			Name:     fmt.Sprintf("%s (%s)", label, leafID[:6]),
			Kind:     "http",
			Endpoint: settings.ProxyRef(pxID),
			Enabled:  true,
		})
		members = append(members, settings.ProxyPoolMember{
			ID:      settings.NewProxyPoolID(),
			PoolID:  leafID,
			Enabled: true,
			Weight:  1,
		})
	}
	group := settings.ProxyPool{
		ID:       settings.NewProxyPoolID(),
		Name:     groupName,
		Kind:     settings.PoolKindGroup,
		Strategy: in.Strategy,
		Enabled:  true,
		Members:  members,
	}
	s.Proxies = append(s.Proxies, newProxies...)
	s.ProxyPools = append(s.ProxyPools, newLeaves...)
	s.ProxyPools = append(s.ProxyPools, group)
	if err := settings.Save(s); err != nil {
		failProxyPoolStorage(rw)
		return
	}
	row, err := proxyPoolView(s, group)
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	rw.WriteHeader(http.StatusCreated)
	writeJSON(rw, map[string]any{"group": row, "imported": len(members)})
}

func handleProxyPoolBulk(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Action    string   `json:"action"`
		MemberIDs []string `json:"memberIDs"`
	}
	if err := decodeStrictJSON(r, &in); err != nil {
		fail(rw, err)
		return
	}
	if len(in.MemberIDs) == 0 {
		fail(rw, errors.New("select at least one member"))
		return
	}
	s, err := settings.LoadChecked()
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	gi := poolByID(s.ProxyPools, r.PathValue("groupID"))
	if gi < 0 || s.ProxyPools[gi].Kind != settings.PoolKindGroup {
		http.NotFound(rw, r)
		return
	}
	g := s.ProxyPools[gi]
	g.Members = slices.Clone(g.Members)

	type bulkOutcome struct {
		MemberID string `json:"memberID"`
		OK       bool   `json:"ok"`
		Error    string `json:"error,omitempty"`
	}
	var outcomes []bulkOutcome
	switch in.Action {
	case "enable", "disable":
		want := in.Action == "enable"
		for _, mid := range in.MemberIDs {
			idx := slices.IndexFunc(g.Members, func(m settings.ProxyPoolMember) bool { return m.ID == mid })
			if idx < 0 {
				outcomes = append(outcomes, bulkOutcome{MemberID: mid, OK: false, Error: "member not found"})
				continue
			}
			g.Members[idx].Enabled = want
			outcomes = append(outcomes, bulkOutcome{MemberID: mid, OK: true})
		}
		s.ProxyPools[gi] = g
		if err := settings.Save(s); err != nil {
			failProxyPoolStorage(rw)
			return
		}
	case "remove-members":
		for _, mid := range in.MemberIDs {
			idx := slices.IndexFunc(g.Members, func(m settings.ProxyPoolMember) bool { return m.ID == mid })
			if idx < 0 {
				outcomes = append(outcomes, bulkOutcome{MemberID: mid, OK: false, Error: "member not found"})
				continue
			}
			g.Members = slices.Delete(g.Members, idx, idx+1)
			outcomes = append(outcomes, bulkOutcome{MemberID: mid, OK: true})
		}
		s.ProxyPools[gi] = g
		if err := settings.Save(s); err != nil {
			failProxyPoolStorage(rw)
			return
		}
	case "test":
		var targets []settings.ProxyPoolMember
		for _, mid := range in.MemberIDs {
			idx := slices.IndexFunc(g.Members, func(m settings.ProxyPoolMember) bool { return m.ID == mid })
			if idx < 0 {
				outcomes = append(outcomes, bulkOutcome{MemberID: mid, OK: false, Error: "member not found"})
				continue
			}
			targets = append(targets, g.Members[idx])
		}
		for _, res := range testMembersBounded(r.Context(), s, targets) {
			outcomes = append(outcomes, bulkOutcome{MemberID: res.MemberID, OK: res.OK, Error: res.Error})
		}
	default:
		fail(rw, fmt.Errorf("unknown bulk action %q", in.Action))
		return
	}
	writeJSON(rw, map[string]any{"results": outcomes})
}

// proxyTraffic reads the process's per-route counters; a var for the tests.
var proxyTraffic = netproxy.TrafficSnapshot

type proxyTrafficRow struct {
	// Kind is overall, pools, direct, pool or removed. Name is the pool's
	// name for a pool and its id for a removed one, empty otherwise.
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
	netproxy.RouteTraffic
}

func addTraffic(a, b netproxy.RouteTraffic) netproxy.RouteTraffic {
	a.Upload += b.Upload
	a.Download += b.Download
	a.Attempts += b.Attempts
	a.KnownUploads += b.KnownUploads
	a.CompleteDownloads += b.CompleteDownloads
	a.SendFailures += b.SendFailures
	a.CancelledDownloads += b.CancelledDownloads
	a.DownloadErrors += b.DownloadErrors
	return a
}

// handleProxyTraffic reports what magpie measured per route since it
// started: everything, the pools together, what did not go through a pool,
// each pool by name in the registry's order, then pools since removed.
// It returns counts only, never an endpoint or a token.
func handleProxyTraffic(rw http.ResponseWriter, r *http.Request) {
	s, err := settings.LoadChecked()
	if err != nil {
		failProxyPoolStorage(rw)
		return
	}
	snap := proxyTraffic()
	var overall, pooled netproxy.RouteTraffic
	for route, t := range snap {
		overall = addTraffic(overall, t)
		if route != netproxy.DirectRoute {
			pooled = addTraffic(pooled, t)
		}
	}
	rows := []proxyTrafficRow{
		{Kind: "overall", RouteTraffic: overall},
		{Kind: "pools", RouteTraffic: pooled},
		{Kind: "direct", RouteTraffic: snap[netproxy.DirectRoute]},
	}
	known := map[string]bool{}
	for _, p := range s.ProxyPools {
		if p.Kind == settings.PoolKindGroup {
			continue // a group sends nothing itself; its members' leaves do
		}
		known[p.ID] = true
		rows = append(rows, proxyTrafficRow{Kind: "pool", Name: p.Name, RouteTraffic: snap[p.ID]})
	}
	var removed []string
	for route := range snap {
		if route != netproxy.DirectRoute && !known[route] {
			removed = append(removed, route)
		}
	}
	slices.Sort(removed)
	for _, id := range removed {
		rows = append(rows, proxyTrafficRow{Kind: "removed", Name: id, RouteTraffic: snap[id]})
	}
	writeJSON(rw, map[string]any{"since": netproxy.TrafficSince().UnixMilli(), "rows": rows})
}

func proxyPoolRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/proxy-pools", handleProxyPools)
	mux.HandleFunc("GET /api/proxy-traffic", handleProxyTraffic)
	mux.HandleFunc("POST /api/proxy-pools", handleProxyPoolCreate)
	mux.HandleFunc("POST /api/proxy-pools/import", handleProxyPoolImport)
	mux.HandleFunc("GET /api/proxy-pools/{id}", handleProxyPoolGet)
	mux.HandleFunc("PUT /api/proxy-pools/{id}", handleProxyPoolUpdate)
	mux.HandleFunc("DELETE /api/proxy-pools/{id}", handleProxyPoolDelete)
	mux.HandleFunc("POST /api/proxy-pools/{id}/test", handleProxyPoolTest)
	mux.HandleFunc("POST /api/proxy-pools/{groupID}/members", handleProxyPoolMemberAdd)
	mux.HandleFunc("PUT /api/proxy-pools/{groupID}/members/{memberID}", handleProxyPoolMemberUpdate)
	mux.HandleFunc("DELETE /api/proxy-pools/{groupID}/members/{memberID}", handleProxyPoolMemberDelete)
	mux.HandleFunc("POST /api/proxy-pools/{groupID}/bulk", handleProxyPoolBulk)
	mux.HandleFunc("POST /api/proxy-pools/cloudflare-deploy", handleProxyPoolDeploy(pooldeploy.Cloudflare))
	mux.HandleFunc("POST /api/proxy-pools/deno-deploy", handleProxyPoolDeploy(pooldeploy.Deno))
	mux.HandleFunc("POST /api/proxy-pools/netlify-deploy", handleProxyPoolDeploy(pooldeploy.Netlify))
	mux.HandleFunc("POST /api/proxy-pools/vercel-deploy", handleProxyPoolDeploy(pooldeploy.Vercel))
}

// cloudflareRelayOrigins builds the exact HTTPS origin allowlist for a
// deployed relay. Configured providers come first; when none exist yet, the
// built-in vendor presets supply a real allowlist so deploy isn't blocked.
// Both sources are real data from this installation, not invented URLs.
func cloudflareRelayOrigins() ([]string, error) {
	var bases []string
	configured := provider.All()
	for _, p := range configured {
		bases = append(bases, p.Chat, p.Responses, p.Anthropic, p.Gemini, p.ModelsURL, p.MediaURL, p.BalanceURL, p.Decide)
		if def := provider.Preset(p.Preset); def != nil {
			bases = append(bases, presetBases(def)...)
		}
	}
	if len(configured) == 0 {
		for _, def := range provider.Presets() {
			bases = append(bases, presetBases(&def)...)
		}
	}
	return pooldeploy.DeriveOrigins(bases)
}

func presetBases(def *provider.PresetDef) []string {
	bases := []string{def.Chat, def.Responses, def.Anthropic, def.Decide}
	for _, region := range def.Regions {
		bases = append(bases, region.Chat, region.Responses, region.Anthropic)
	}
	return bases
}

func handleProxyPoolDeploy(kind pooldeploy.Kind) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		capability, err := pooldeploy.CapabilityFor(kind)
		if err != nil {
			fail(rw, err)
			return
		}
		if !capability.Supported {
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(http.StatusNotImplemented)
			_ = json.NewEncoder(rw).Encode(map[string]any{"error": capability.Reason, "manual": capability.Manual, "supported": false})
			return
		}
		var input struct {
			Name           string   `json:"name"`
			Project        string   `json:"project"`
			ProjectName    string   `json:"projectName"`
			Token          string   `json:"token"`
			AccountID      string   `json:"accountId"`
			OrgDomain      string   `json:"orgDomain"`
			AllowedOrigins []string `json:"allowedOrigins"`
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
		if err != nil || len(data) > 1<<20 {
			fail(rw, errors.New("deployment request body exceeds 1 MiB"))
			return
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&input); err != nil {
			fail(rw, errors.New("invalid deployment request"))
			return
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			fail(rw, errors.New("deployment request must contain one JSON object"))
			return
		}
		if len(input.Token) > 8192 {
			fail(rw, errors.New("deployment token exceeds its size limit"))
			return
		}
		project := strings.TrimSpace(input.Project)
		if project == "" {
			project = strings.TrimSpace(input.ProjectName)
		}
		poolName := strings.TrimSpace(input.Name)
		if poolName == "" {
			poolName = project
		}
		if poolName == "" || len(poolName) > 120 {
			fail(rw, errors.New("pool name must contain 1 to 120 characters"))
			return
		}
		before, err := settings.LoadChecked()
		if err != nil {
			failProxyPoolStorage(rw)
			return
		}
		var existing *settings.ProxyPool
		for _, old := range before.ProxyPools {
			if strings.EqualFold(strings.TrimSpace(old.Name), poolName) {
				if (kind == pooldeploy.Cloudflare || kind == pooldeploy.Vercel) && old.Kind == string(kind) {
					copy := old
					existing = &copy
					break
				}
				fail(rw, errors.New("a proxy pool with this name already exists"))
				return
			}
		}
		origins := input.AllowedOrigins
		if kind == pooldeploy.Cloudflare || kind == pooldeploy.Vercel {
			if strings.TrimSpace(input.Token) == "" {
				fail(rw, errors.New("provider deployment token is required"))
				return
			}
			if kind == pooldeploy.Cloudflare && strings.TrimSpace(input.AccountID) == "" {
				fail(rw, errors.New("Cloudflare account ID is required and must be valid"))
				return
			}
			// OmniRoute Cloudflare and Vercel workers enforce SSRF guards
			// (isPrivateHostname + resolveRelayTarget) rather than a static
			// allowlist. Keep AllowedOrigins empty on new deploys so newly
			// added providers work immediately; preserve existing origins on
			// same-name redeploy.
			if len(origins) == 0 && existing != nil && len(existing.AllowedOrigins) > 0 {
				origins = slices.Clone(existing.AllowedOrigins)
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		defer cancel()
		var relayToken string
		if existing != nil {
			relayToken = existing.Token
		}
		result, err := deployProxyPool(ctx, kind, pooldeploy.Request{
			Name: poolName, Project: project, Token: input.Token,
			RelayToken: relayToken, AccountID: input.AccountID, OrgDomain: input.OrgDomain, Origins: origins,
		})
		if err != nil {
			fail(rw, err)
			return
		}
		s, err := settings.LoadChecked()
		if err != nil {
			failProxyPoolStorage(rw)
			return
		}
		name := poolName
		var updated settings.ProxyPool
		for i, old := range s.ProxyPools {
			if strings.EqualFold(strings.TrimSpace(old.Name), name) {
				if (kind == pooldeploy.Cloudflare || kind == pooldeploy.Vercel) && old.Kind == string(kind) && existing != nil && old.ID == existing.ID {
					old.Endpoint = result.Endpoint
					old.Token = result.Token
					old.AllowedOrigins = origins
					s.ProxyPools[i] = old
					updated = old
					break
				}
				fail(rw, errors.New("a proxy pool with this name already exists; the remote relay was deployed and must be removed in its vendor dashboard"))
				return
			}
		}
		if updated.ID == "" {
			updated = settings.ProxyPool{ID: settings.NewProxyPoolID(), Name: name, Kind: string(kind), Endpoint: result.Endpoint, Token: result.Token, AllowedOrigins: origins, Enabled: true}
			if err := settings.ValidateProxyPool(updated); err != nil {
				fail(rw, errors.New("relay deployed but its local pool configuration could not be validated"))
				return
			}
			s.ProxyPools = append(s.ProxyPools, updated)
		}
		if err := settings.Save(s); err != nil {
			failProxyPoolStorage(rw)
			return
		}
		netproxy.ClosePool(updated.ID)
		row, err := proxyPoolView(s, updated)
		if err != nil {
			failProxyPoolStorage(rw)
			return
		}
		writeJSON(rw, map[string]any{"pool": row, "deployUrl": result.Endpoint, "supported": true, "notice": capability.Manual})
	}
}

var deployProxyPool = pooldeploy.Deploy
