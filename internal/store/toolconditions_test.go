package store

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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
	if err := st.DeleteToolRule(t.Context(), annID, secondRule); err != nil {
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
			Patterns: []ToolPattern{when(issueRead, broken)}}, i == 0)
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
