package cmd

import (
	"context"
	"log/slog"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/metrics"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	maxPurgeInterval = time.Hour
	minPurgeInterval = time.Minute
)

// purgeInterval is how often expired entries are removed: every hour, or
// more often for a retention below an hour. Pages never show expired entries,
// so this only decides how long they stay in the database.
func purgeInterval(retention time.Duration) time.Duration {
	return min(max(retention, minPurgeInterval), maxPurgeInterval)
}

// purgeExpired removes expired audit entries, requests, tokens and unused OAuth
// keys now and then on schedule, until ctx ends.
func purgeExpired(ctx context.Context, st *store.Store, m *metrics.Metrics, retention, codeTTL time.Duration,
	logger *slog.Logger) {
	tick := time.NewTicker(purgeInterval(retention))
	defer tick.Stop()
	for {
		now := time.Now()
		n, err := st.DeleteAuditOlderThan(ctx, now.Add(-retention))
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			logger.Error("audit purge", "error", err)
		default:
			m.AuditPurged(now)
			if n > 0 {
				logger.Info("audit purge removed entries", "count", n)
			}
		}
		if err := st.RemoveExpired(ctx, now, now.Add(-retention), codeTTL); err != nil && ctx.Err() == nil {
			logger.Error("remove expired tokens, requests and keys", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
