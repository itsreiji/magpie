package netproxy

import (
	"context"
	"sync"
	"time"

	"github.com/yetone/magpie/internal/settings"
)

const poolMonitorTick = 5 * time.Second

// StartPoolMonitor runs an immediate probe pass over distinct enabled leaf
// pools and then probes each leaf at its configured HealthIntervalSeconds
// until ctx is cancelled.
func StartPoolMonitor(ctx context.Context) {
	lastProbed := make(map[string]time.Time)
	runPass := func() {
		pools, err := settings.ProxyPoolsStrict()
		if err != nil {
			return
		}
		now := time.Now()
		var due []settings.ProxyPool
		for _, p := range pools {
			if p.Kind == settings.PoolKindGroup || !p.Enabled || !poolUsable(p) {
				continue
			}
			interval := settings.EffectiveHealthInterval(p)
			if last, ok := lastProbed[p.ID]; !ok || now.Sub(last) >= interval {
				lastProbed[p.ID] = now
				due = append(due, p)
			}
		}
		if len(due) == 0 {
			return
		}
		sem := make(chan struct{}, 8)
		var wg sync.WaitGroup
		for _, leaf := range due {
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			go func(p settings.ProxyPool) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				probeCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
				defer cancel()
				code, lat, probeErr := ProbePoolLeaf(probeCtx, p)
				RecordLeafProbe(p.ID, code, lat, probeErr)
			}(leaf)
		}
		wg.Wait()
	}

	runPass()
	ticker := time.NewTicker(poolMonitorTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runPass()
		}
	}
}
