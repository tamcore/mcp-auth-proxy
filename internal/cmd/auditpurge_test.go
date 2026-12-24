package cmd

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/metrics"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestPurgeInterval(t *testing.T) {
	for retention, want := range map[time.Duration]time.Duration{
		time.Second: time.Minute, 5 * time.Minute: 5 * time.Minute, time.Hour: time.Hour, 720 * time.Hour: time.Hour,
	} {
		if got := purgeInterval(retention); got != want {
			t.Errorf("retention %v: every %v, want %v", retention, got, want)
		}
	}
}

// TestRunningProcessPurgesOnSchedule moves a fake clock past the retention
// while the purge runs.
func TestRunningProcessPurgesOnSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "proxy.db"))
		if err != nil {
			t.Fatal(err)
		}
		const user, retention = "u_1", 2 * time.Hour
		if err := st.CreateUser(t.Context(), &store.User{ID: user, Username: "u", CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		add := func(id string) {
			t.Helper()
			e := &store.AuditEntry{ID: id, UserID: user, KeyID: "k", KeyLabel: "k", ToolName: "t", CreatedAt: time.Now()}
			if err := st.AppendAudit(t.Context(), e); err != nil {
				t.Fatal(err)
			}
		}
		stored := func() int {
			t.Helper()
			entries, err := st.ListAuditForUser(t.Context(), user, store.AuditQuery{})
			if err != nil {
				t.Fatal(err)
			}
			return len(entries)
		}
		m := metrics.New(nil, nil, nil)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		add("a_first")
		go func() {
			defer close(done)
			purgeAudit(ctx, st, m, retention, slog.New(slog.NewTextHandler(io.Discard, nil)))
		}()
		time.Sleep(90 * time.Minute)
		add("a_second")
		if n := stored(); n != 2 {
			t.Fatalf("%d entries within the retention, want 2", n)
		}
		time.Sleep(100 * time.Minute) // the purge at 3h removes the first one
		synctest.Wait()
		if n := stored(); n != 1 {
			t.Fatalf("%d entries after the scheduled purge, want 1", n)
		}
		last := time.Now().Add(-10 * time.Minute).Unix()
		const name = "mcp_proxy_audit_purge_last_success_timestamp_seconds"
		families, err := m.Registry().Gather()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range families {
			if f.GetName() == name {
				found = f.GetMetric()[0].GetGauge().GetValue() == float64(last)
			}
		}
		if !found {
			t.Error("the metric does not have the time of the last purge")
		}
		cancel()
		<-done
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	})
}
