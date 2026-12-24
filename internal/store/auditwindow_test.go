package store

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

const auditOwner, auditOther = "u_audit", "u_other"

func auditUsers(t *testing.T, st *Store, now time.Time) {
	t.Helper()
	for _, id := range []string{auditOwner, auditOther} {
		if err := st.CreateUser(t.Context(), &User{ID: id, Username: id, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
}

func addAudit(t *testing.T, st *Store, user, id string, at time.Time) {
	t.Helper()
	e := &AuditEntry{ID: id, UserID: user, KeyID: "k", KeyLabel: "k", ToolName: "t", Arguments: "{}",
		Outcome: AuditSuccess, CreatedAt: at}
	if err := st.AppendAudit(t.Context(), e); err != nil {
		t.Fatal(err)
	}
}

func auditIDs(t *testing.T, st *Store, user string, q AuditQuery) []string {
	t.Helper()
	entries, err := st.ListAuditForUser(t.Context(), user, q)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		ids = append(ids, e.ID)
	}
	return ids
}

func TestHistoryCountAndPurgeShareTheCutoff(t *testing.T) {
	st := openTest(t)
	cutoff := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) // no fraction, unlike its neighbours
	auditUsers(t, st, cutoff)
	addAudit(t, st, auditOwner, "a_before", cutoff.Add(-time.Nanosecond))
	addAudit(t, st, auditOwner, "a_at", cutoff)
	addAudit(t, st, auditOwner, "a_after", cutoff.Add(time.Nanosecond))
	addAudit(t, st, auditOther, "a_other", cutoff.Add(-time.Hour))
	want := []string{"a_after", "a_at"}
	for _, step := range []string{"before the purge", "after it"} {
		if got := auditIDs(t, st, auditOwner, AuditQuery{Since: cutoff}); !slices.Equal(got, want) {
			t.Errorf("%s: history %q, want %q", step, got, want)
		}
		stats, err := st.ActivityStats(t.Context(), cutoff, cutoff)
		if err != nil {
			t.Fatal(err)
		}
		if stats.Total.ToolCalls != 2 || stats.Users[auditOwner].ToolCalls != 2 {
			t.Errorf("%s: %d calls counted, want 2", step, stats.Total.ToolCalls)
		}
		removed, err := st.DeleteAuditOlderThan(t.Context(), cutoff)
		if err != nil || (step == "before the purge") != (removed == 2) {
			t.Errorf("%s: %d rows removed, %v", step, removed, err)
		}
	}
	if got := auditIDs(t, st, auditOwner, AuditQuery{}); !slices.Equal(got, want) {
		t.Errorf("left in the database: %q", got)
	}
}

func TestPurgeRemovesMoreThanOneBatch(t *testing.T) {
	st := openTest(t)
	now := nowUTC()
	auditUsers(t, st, now)
	const old = 2*auditPurgeBatch + 1
	if _, err := st.db.ExecContext(t.Context(), `
WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
INSERT INTO audit_log (id, user_id, key_id, key_label, tool_name, arguments, created_at)
SELECT 'a_' || i, ?, 'k', 'k', 't', '{}', ? FROM n`, old, auditOwner, auditTime(now.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	addAudit(t, st, auditOwner, "a_new", now)
	if n, err := st.DeleteAuditOlderThan(t.Context(), now.Add(-time.Minute)); err != nil || n != old {
		t.Fatalf("removed %d, want %d, %v", n, old, err)
	}
	if got := auditIDs(t, st, auditOwner, AuditQuery{}); !slices.Equal(got, []string{"a_new"}) {
		t.Fatalf("left: %d entries", len(got))
	}
}

// TestPagesCoverEveryEntryOnce has groups of equal times that cross the page
// boundaries, and another user's entries at the same times.
func TestPagesCoverEveryEntryOnce(t *testing.T) {
	st := openTest(t)
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	auditUsers(t, st, base)
	const entries, page = 257, 50
	want := make([]string, 0, entries)
	for i := range entries {
		at := base.Add(time.Duration(i/7) * 100 * time.Millisecond)
		id := fmt.Sprintf("a_%03d", i)
		addAudit(t, st, auditOwner, id, at)
		addAudit(t, st, auditOther, "other_"+id, at)
		want = append(want, id)
	}
	slices.Reverse(want)
	var got []string
	q := AuditQuery{Limit: page}
	for {
		list, err := st.ListAuditForUser(t.Context(), auditOwner, q)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range list {
			got = append(got, e.ID)
		}
		if len(list) < page {
			break
		}
		cursor, err := ParseAuditCursor(list[page-1].Cursor().String()) // as in a page address
		if err != nil {
			t.Fatal(err)
		}
		q.Before = &cursor
	}
	if !slices.Equal(got, want) {
		t.Fatalf("the pages have %d entries, want %d in order", len(got), len(want))
	}
}

func TestParseAuditCursorRefusesOtherText(t *testing.T) {
	for _, text := range []string{"", "_", "a_x", "2026-01-02T03:04:05Z", "2026-01-02T03:04:05Z_", "x_a_1"} {
		if c, err := ParseAuditCursor(text); err == nil {
			t.Errorf("%q was read as %v", text, c)
		}
	}
}

func TestAuditUpgradeSortsOldTimesAndLeavesTheOutcomeOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.db")
	old := openBefore(t, path, "0016_audit_outcome.sql")
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	auditUsers(t, old, base)
	times := map[string]time.Time{"a_1": base, "a_2": base.Add(100 * time.Millisecond),
		"a_3": base.Add(120 * time.Millisecond), "a_4": base.Add(time.Second - time.Nanosecond), "a_5": base.Add(time.Second)}
	for id, at := range times {
		if _, err := old.db.ExecContext(t.Context(), `
INSERT INTO audit_log (id, user_id, key_id, key_label, tool_name, arguments, created_at)
VALUES (?, ?, 'k', 'k', 't', '{}', ?)`, id, auditOwner, FormatTime(at)); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	entries, err := st.ListAuditForUser(t.Context(), auditOwner, AuditQuery{})
	if err != nil || len(entries) != len(times) {
		t.Fatalf("%d entries, %v", len(entries), err)
	}
	for i, e := range entries {
		if want := fmt.Sprintf("a_%d", len(times)-i); e.ID != want || !e.CreatedAt.Equal(times[e.ID]) || e.Outcome != "" {
			t.Errorf("entry %d: %s at %v, outcome %q; want %s", i, e.ID, e.CreatedAt, e.Outcome, want)
		}
	}
}
