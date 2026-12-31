package store

import (
	"path/filepath"
	"slices"
	"testing"
)

const patternRule, lists, listIssues = "r_pattern", "list_*", "list_issues"

func pattern(text string) ToolPattern {
	return ToolPattern{Provider: prov, Server: ruleGitHub, Pattern: text}
}

func TestPatternCoversMatchingToolsOfOneServer(t *testing.T) {
	st := openTest(t)
	seedRuleKeys(t, st)
	saveRule(t, st, ToolRule{ID: patternRule, UserID: annID, KeyIDs: []string{annKey},
		Patterns: []ToolPattern{pattern(lists), pattern("*_read")}}, true)
	for _, name := range []string{listIssues, "list_", "list_added_later", "issue_read"} {
		wantMatch(t, st, annKey, target(name), patternRule)
		wantMatch(t, st, annOther, target(name), "")
		wantMatch(t, st, benKey, target(name), "")
		wantMatch(t, st, testKeyID, target(name), "")
	}
	for _, near := range []ToolTarget{
		target("issue_write"), target("LIST_issues"), target("a_list_b"), target(""),
		{Provider: "config:2", Server: ruleGitHub, Tool: listIssues},
		{Provider: "", Server: ruleGitHub, Tool: listIssues},
		{Provider: prov, Server: testUpstream, Tool: listIssues},
	} {
		wantMatch(t, st, annKey, near, "")
	}
	if err := st.UpdateKeyUpstreams(t.Context(), annKey, annID, []string{testUpstream}); err != nil {
		t.Fatal(err)
	}
	wantMatch(t, st, annKey, target(listIssues), "") // the key lost the server
}

func TestPatternsAreEditedAndSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.db")
	st, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	seedRuleKeys(t, st)
	r := ToolRule{ID: patternRule, UserID: annID, AllKeys: true, Tools: []ToolTarget{target(listIssues)},
		Patterns: []ToolPattern{pattern(lists)}}
	saveRule(t, st, r, true)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if st, err = Open(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	rules, err := st.ListToolRules(t.Context(), annID)
	if err != nil || len(rules) != 1 || !slices.Equal(rules[0].Patterns, r.Patterns) ||
		!slices.Equal(rules[0].Tools, r.Tools) {
		t.Fatalf("after a restart: %+v, %v", rules, err)
	}
	wantMatch(t, st, annKey, target("list_new"), patternRule)

	if _, err := st.db.ExecContext(t.Context(), `CREATE TRIGGER full BEFORE INSERT ON tool_rule_patterns
BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	r.Revision = rules[0].Revision
	wider := r
	wider.Patterns = []ToolPattern{pattern("*")}
	if err := st.SaveToolRule(t.Context(), &wider, false); err == nil {
		t.Fatal("the save did not fail")
	}
	wantMatch(t, st, annKey, target("issue_write"), "")
	wantMatch(t, st, annKey, target("list_new"), patternRule)

	r.Patterns = nil // only the exact tool stays
	saveRule(t, st, r, false)
	wantMatch(t, st, annKey, target("list_new"), "")
	wantMatch(t, st, annKey, target(listIssues), patternRule)
	if err := st.DeleteToolRule(t.Context(), annID, patternRule, r.Revision+1, nil); err != nil {
		t.Fatal(err)
	}
	wantMatch(t, st, annKey, target(listIssues), "")
}

// A tool can have a star in its name. An exact entry never is a pattern.
func TestExactToolIsNeverAPattern(t *testing.T) {
	st := openTest(t)
	seedRuleKeys(t, st)
	saveRule(t, st, ToolRule{ID: digestRule, UserID: annID, AllKeys: true, Tools: []ToolTarget{target(lists)}}, true)
	wantMatch(t, st, annKey, target(lists), digestRule)
	wantMatch(t, st, annKey, target(listIssues), "")
	exact := ToolRule{ID: patternRule, UserID: annID, AllKeys: true, Patterns: []ToolPattern{pattern(listIssues)},
		CreatedAt: nowUTC()}
	if err := st.SaveToolRule(t.Context(), &exact, true); err == nil {
		t.Error("a pattern without a wildcard was stored")
	}
}

func TestAlwaysAllowReusesAPattern(t *testing.T) {
	st, now := openTest(t), nowUTC()
	seedRuleKeys(t, st)
	pendingFor(t, st, "c1", now)
	saveRule(t, st, ToolRule{ID: patternRule, UserID: annID, KeyIDs: []string{annKey},
		Patterns: []ToolPattern{pattern("sea*")}}, true)
	id, err := st.AllowPendingTool(t.Context(), "c1", target(search), draftFor(annID, now))
	if err != nil || id != patternRule {
		t.Fatalf("rule %q, %v", id, err)
	}
	if rules, err := st.ListToolRules(t.Context(), annID); err != nil || len(rules) != 1 || len(rules[0].Tools) != 0 {
		t.Errorf("rules %+v, %v", rules, err)
	}
}
