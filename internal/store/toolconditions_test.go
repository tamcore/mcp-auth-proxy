package store

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
)

const (
	issueRead  = "issue_read"
	ourRepo    = `(owner="tamcore", repo="proxy")`
	mcpRepos   = `(owner="tamcore", repo~="mcp-*")`
	ourArgs    = `{"owner":"tamcore","repo":"proxy"}`
	mcpArgs    = `{"owner":"tamcore","repo":"mcp-x"}`
	mixedArgs  = `{"owner":"other","repo":"mcp-x"}`
	secondRule = "r_second"
)

func when(tool, conditions string) ToolPattern {
	return ToolPattern{Provider: prov, Server: ruleGitHub, Pattern: tool, Conditions: conditions}
}

func callWith(args string) *toolselect.Call {
	text := map[string]any{"type": "string"}
	return &toolselect.Call{Arguments: json.RawMessage(args),
		Schema: map[string]any{"properties": map[string]any{"owner": text, "repo": text}}}
}

// wantCall checks which rule lets annKey make the call; empty stands for none.
func wantCall(t *testing.T, st *Store, tool, args, want string) {
	t.Helper()
	got, err := st.MatchToolRule(t.Context(), annKey, target(tool), callWith(args))
	if got != want || (err == nil) != (want != "") {
		t.Errorf("%s %s: rule %q, %v, want %q", tool, args, got, err, want)
	}
}

func TestConditionsBelongToTheirOwnEntry(t *testing.T) {
	st := openTest(t)
	seedRuleKeys(t, st)
	saveRule(t, st, ToolRule{ID: digestRule, UserID: annID, KeyIDs: []string{annKey}, Patterns: []ToolPattern{
		when(issueRead, ourRepo), when(lists, `(owner="other", repo="proxy")`)}}, true)
	saveRule(t, st, ToolRule{ID: secondRule, UserID: annID, AllKeys: true, Patterns: []ToolPattern{
		when(issueRead, mcpRepos)}}, true)
	wantCall(t, st, issueRead, ourArgs, digestRule)
	wantCall(t, st, issueRead, mcpArgs, secondRule) // the first entry does not hide this one
	wantCall(t, st, issueRead, mixedArgs, "")       // the owner of one entry, the repo of another one
	wantCall(t, st, issueRead, `{"owner":"other","repo":"proxy"}`, "")
	wantCall(t, st, "list_new", ourArgs, "")
	wantCall(t, st, "list_new", `{"owner":"other","repo":"proxy"}`, digestRule)
	wantCall(t, st, "issue_write", ourArgs, "")
	wantCall(t, st, issueRead, "", "")
	wantMatch(t, st, annKey, target(issueRead), "") // without a call, nothing is known about the arguments
	if got, err := st.MatchToolRule(t.Context(), annOther, target(issueRead), callWith(ourArgs)); err == nil {
		t.Errorf("another key gets rule %s", got)
	}
}

func TestBroaderEntryHidesConditionsOnlyWhileItExists(t *testing.T) {
	st := openTest(t)
	seedRuleKeys(t, st)
	saveRule(t, st, ToolRule{ID: digestRule, UserID: annID, AllKeys: true,
		Patterns: []ToolPattern{when(issueRead, ourRepo)}}, true)
	saveRule(t, st, ToolRule{ID: secondRule, UserID: annID, AllKeys: true, Tools: []ToolTarget{target(issueRead)}}, true)
	wantCall(t, st, issueRead, mixedArgs, secondRule)
	if err := st.DeleteToolRule(t.Context(), annID, secondRule, 1, nil); err != nil {
		t.Fatal(err)
	}
	wantCall(t, st, issueRead, mixedArgs, "")
	wantCall(t, st, issueRead, ourArgs, digestRule)
}

func TestConditionsAreEditedAndSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.db")
	st, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	seedRuleKeys(t, st)
	r := ToolRule{ID: digestRule, UserID: annID, AllKeys: true, Patterns: []ToolPattern{
		pattern(lists), when(issueRead, mcpRepos), when(lists, mcpRepos), when(issueRead, ourRepo)}}
	saveRule(t, st, r, true)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if st, err = Open(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	rules, err := st.ListToolRules(t.Context(), annID)
	if err != nil || len(rules) != 1 || len(rules[0].Patterns) != len(r.Patterns) ||
		slices.ContainsFunc(r.Patterns, func(p ToolPattern) bool { return !slices.Contains(rules[0].Patterns, p) }) {
		t.Fatalf("after a restart: %+v, %v", rules, err)
	}
	wantCall(t, st, issueRead, mcpArgs, digestRule)
	r.Revision = rules[0].Revision
	r.Patterns = []ToolPattern{when(issueRead, ourRepo)}
	saveRule(t, st, r, false)
	wantCall(t, st, issueRead, mcpArgs, "")
	wantCall(t, st, issueRead, ourArgs, digestRule)
	wantCall(t, st, "list_new", mcpArgs, "")
}

func TestDamagedConditionsAllowNothing(t *testing.T) {
	st, now := openTest(t), nowUTC()
	seedRuleKeys(t, st)
	for i, broken := range []string{"()", "x", `(owner="tamcore"`, `(owner~~"x")`, " "} {
		saveRule(t, st, ToolRule{ID: digestRule, UserID: annID, AllKeys: true,
			Revision: int64(i), Patterns: []ToolPattern{when(issueRead, broken)}}, i == 0)
		wantCall(t, st, issueRead, ourArgs, "")
	}
	if _, err := st.db.ExecContext(t.Context(), `UPDATE tool_rule_conditions SET conditions = ''`); err == nil {
		t.Error("an entry without conditions can be stored")
	}
	_, err := st.MatchToolRule(t.Context(), annKey, target(issueRead), callWith(ourArgs))
	if err == nil || !strings.Contains(err.Error(), digestRule) {
		t.Errorf("the damage is not reported: %v", err)
	}
	saveRule(t, st, ToolRule{ID: secondRule, UserID: annID, AllKeys: true,
		Patterns: []ToolPattern{when(issueRead, ourRepo)}, CreatedAt: now}, true)
	wantCall(t, st, issueRead, ourArgs, secondRule)
}

// Always allow means all arguments, so a rule with conditions is no reason to
// keep the rule from being created.
func TestAlwaysAllowIgnoresConditions(t *testing.T) {
	st, now := openTest(t), nowUTC()
	seedRuleKeys(t, st)
	pendingFor(t, st, "c1", now)
	saveRule(t, st, ToolRule{ID: digestRule, UserID: annID, AllKeys: true,
		Patterns: []ToolPattern{when(search, `(repo~="*")`), when("*", `(owner~="*")`)}}, true)
	draft := draftFor(annID, now)
	id, err := st.AllowPendingTool(t.Context(), "c1", target(search), draft)
	if err != nil || id != draft.ID {
		t.Fatalf("rule %q, %v", id, err)
	}
	wantMatch(t, st, annKey, target(search), draft.ID)
}

func TestLogNameHasNoValues(t *testing.T) {
	for want, p := range map[string]ToolPattern{
		ruleGitHub + "__list_*":              pattern(lists),
		ruleGitHub + "__list_*(owner, repo)": when(lists, ourRepo),
		ruleGitHub + "__list_*(?)":           when(lists, `(owner="secret`),
	} {
		if got := p.LogName(); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// A database that already has sessions for single servers keeps them and its
// rules, and gets the table for conditions once.
func TestConditionsMigrationKeepsSessionsAndRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.db")
	old, now := openBefore(t, path, "0023_tool_conditions.sql"), nowUTC()
	seedTwoServers(t, old)
	soon, later := now.Add(time.Hour), now.Add(2*time.Hour)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO sessions (key_id, all_servers, server, provider, created_at, expires_at, origin)
VALUES (?1, 0, ?2, ?3, ?4, ?5, 'otp'), (?1, 1, '', '', ?4, ?6, 'approve')`,
			[]any{twoServersKey, hub, scopeOf(hub).Provider, FormatTime(now), FormatTime(later), FormatTime(soon)}},
		{`INSERT INTO tool_rules (id, user_id, name, all_keys, created_at) VALUES ('r_old', ?, 'old', 1, ?)`,
			[]any{annID, FormatTime(now)}},
		{`INSERT INTO tool_rule_patterns (rule_id, provider, server, pattern) VALUES ('r_old', ?, ?, 'list_*')`,
			[]any{prov, ruleGitHub}},
	} {
		if _, err := old.db.ExecContext(t.Context(), q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	wantSessions := map[Scope]time.Time{scopeOf(hub): later, AllServers(): soon}
	for range 2 { // the second start has nothing to do
		st, err := Open(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		wantMigrated(t, st, now, wantSessions)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func wantMigrated(t *testing.T, st *Store, now time.Time, ends map[Scope]time.Time) {
	t.Helper()
	open, err := st.SessionsOfUser(t.Context(), annID, now)
	got := map[Scope]time.Time{}
	for _, s := range open[twoServersKey] {
		got[s.Scope] = s.ExpiresAt
	}
	if err != nil || !maps.EqualFunc(got, ends, time.Time.Equal) {
		t.Errorf("sessions %+v, %v", open, err)
	}
	rules, err := st.ListToolRules(t.Context(), annID)
	if err != nil || len(rules) != 1 || !slices.Equal(rules[0].Patterns, []ToolPattern{pattern(lists)}) {
		t.Errorf("rules %+v, %v", rules, err)
	}
	var tables, entries int
	if err := st.db.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM sqlite_master
WHERE type = 'table' AND name = 'tool_rule_conditions'), (SELECT count(*) FROM tool_rule_conditions)`).Scan(
		&tables, &entries); err != nil || tables != 1 || entries != 0 {
		t.Errorf("%d tables with %d entries, %v", tables, entries, err)
	}
}
