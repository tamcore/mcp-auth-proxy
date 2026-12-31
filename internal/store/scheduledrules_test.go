package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
)

func testWindow(t *testing.T, st *Store) *Schedule {
	t.Helper()
	s := &Schedule{ID: "s_digest", UserID: annID, Name: "Lunch", Start: noonStart, Zone: berlin,
		Repeat: testDaily, Minutes: 30, ReadOnly: true}
	if err := st.SaveSchedule(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestScheduledRulesCheckOneCompleteGrant(t *testing.T) {
	st := openTest(t)
	seedRuleKeys(t, st)
	s := testWindow(t, st)
	saveRule(t, st, ToolRule{ID: digestRule, UserID: annID, KeyIDs: []string{annKey}, Schedule: s,
		Tools: []ToolTarget{target(search)}, Patterns: []ToolPattern{when("list_*", ""), when(issueRead, ourRepo)}}, true)
	at := time.Date(2026, 1, 1, 11, 0, 0, 0, time.UTC)
	check := func(tool string, call *toolselect.Call, offset time.Duration, want string) {
		t.Helper()
		got, err := matchToolRule(t.Context(), st.db, annKey, target(tool), call, func() time.Time { return at.Add(offset) })
		if got != want || (want == "" && !errors.Is(err, ErrNotFound)) || (want != "" && err != nil) {
			t.Errorf("%s offset %v: got %q %v, want %q", tool, offset, got, err, want)
		}
	}
	for _, tool := range []string{search, "list_issues", issueRead} {
		call := callWith(ourArgs)
		check(tool, call, 0, "")
		call.ReadOnly = true
		check(tool, call, 0, digestRule)
		check(tool, call, -time.Nanosecond, "")
		check(tool, call, 30*time.Minute, "")
		check(tool, nil, 0, "")
	}
	wrong := callWith(mixedArgs)
	wrong.ReadOnly = true
	check(issueRead, wrong, 0, "")
	// A nonportable zone already in the database must disable its grant.
	const changeZone = "UPDATE tool_schedules SET zone = 'Europe/./Berlin' WHERE id = ?"
	if _, err := st.db.ExecContext(t.Context(), changeZone, s.ID); err != nil {
		t.Fatal(err)
	}
	check(search, wrong, 0, "")
	saveRule(t, st, ToolRule{ID: secondRule, UserID: annID, AllKeys: true, Tools: []ToolTarget{target(search)}}, true)
	check(search, wrong, -time.Hour, secondRule)
	check(search, nil, 0, secondRule)
}

func TestSchedulesAreOwnedSharedAndProtected(t *testing.T) {
	st := openTest(t)
	seedRuleKeys(t, st)
	ctx := t.Context()
	s := testWindow(t, st)
	r := ToolRule{ID: digestRule, UserID: benID, Schedule: s, AllKeys: true, Tools: []ToolTarget{target(search)}}
	if err := st.SaveToolRule(ctx, &r, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign link: %v", err)
	}
	if got, err := st.ListSchedules(ctx, benID); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	if err := st.DeleteSchedule(ctx, benID, s.ID, s.Revision); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func annSchedule(t *testing.T, st *Store) *Schedule {
	t.Helper()
	schedules, err := st.ListSchedules(t.Context(), annID)
	if err != nil || len(schedules) != 1 {
		t.Fatal(schedules, err)
	}
	return schedules[0]
}

func TestSharedScheduleRevision(t *testing.T) {
	st := openTest(t)
	seedRuleKeys(t, st)
	ctx := t.Context()
	s := testWindow(t, st)
	r := ToolRule{ID: digestRule, UserID: annID, Schedule: s, AllKeys: true, Tools: []ToolTarget{target(search)}}
	saveRule(t, st, r, true)
	if err := st.SaveSchedule(ctx, s); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale edit: %v", err)
	}
	r.Schedule, r.ID = annSchedule(t, st), secondRule
	if err := st.DeleteSchedule(ctx, annID, s.ID, r.Schedule.Revision); !errors.Is(err, ErrChanged) {
		t.Fatalf("in use: %v", err)
	}
	saveRule(t, st, r, true)
	rules, err := st.ListToolRules(ctx, annID)
	if err != nil || len(rules) != 2 || rules[0].Schedule.ID != s.ID || !rules[1].Schedule.ReadOnly {
		t.Fatal(rules, err)
	}
	updated := *rules[0].Schedule
	updated.Minutes = 10
	if err := st.SaveSchedule(ctx, &updated); err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		if err := st.DeleteToolRule(ctx, annID, rule.ID, rule.Revision, rule.Schedule); !errors.Is(err, ErrChanged) {
			t.Fatalf("delete with stale schedule: %v", err)
		}
		rule.Schedule = annSchedule(t, st)
		if err := st.DeleteToolRule(ctx, annID, rule.ID, rule.Revision, rule.Schedule); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.DeleteSchedule(ctx, annID, s.ID, updated.Revision); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale delete: %v", err)
	}
	if err := st.DeleteSchedule(ctx, annID, s.ID, annSchedule(t, st).Revision); err != nil {
		t.Fatal(err)
	}
}

func TestAlwaysAllowNeedsAnUnscheduledRule(t *testing.T) {
	st, now := openTest(t), nowUTC()
	seedRuleKeys(t, st)
	pendingFor(t, st, "c1", now)
	window := testWindow(t, st)
	saveRule(t, st, ToolRule{ID: digestRule, UserID: annID, AllKeys: true,
		Schedule: window, Tools: []ToolTarget{target(search)}}, true)
	draft := draftFor(annID, now)
	id, err := st.AllowPendingTool(t.Context(), "c1", target(search), draft)
	if err != nil || id != draft.ID {
		t.Fatalf("always allow: %q, %v", id, err)
	}
	wantMatch(t, st, annKey, target(search), draft.ID)
}

func TestScheduleMigrationAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.db")
	ctx := t.Context()
	old := openBefore(t, path, "0024_tool_schedules.sql")
	seedRuleKeys(t, old)
	if _, err := old.db.ExecContext(ctx, `
INSERT INTO tool_rules (id,user_id,name,all_keys,created_at) VALUES (?,?,?,1,?)`,
		digestRule, annID, "existing", FormatTime(nowUTC())); err != nil {
		t.Fatal(err)
	}
	if _, err := old.db.ExecContext(ctx, `INSERT INTO tool_rule_tools (rule_id,provider,server,tool)
 VALUES (?,?,?,?)`, digestRule, prov, ruleGitHub, search); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	wantMatch(t, st, annKey, target(search), digestRule)
	saved := reviewedRule(t, st)
	if saved.Revision != 1 || saved.Schedule != nil {
		t.Fatal(saved)
	}
	saved.Schedule = testWindow(t, st)
	saveRule(t, st, *saved, false)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	rule := reviewedRule(t, reopened)
	if rule.Revision != 2 || rule.Schedule == nil || !rule.Schedule.ReadOnly {
		t.Fatal(rule)
	}
	wantMatch(t, reopened, annKey, target(search), "")
}
