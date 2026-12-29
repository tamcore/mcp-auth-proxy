package store

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

const (
	annID, benID       = "u_ann", "u_ben"
	annKey, annOther   = "k_ann", "k_ann_other"
	annOAuth, benKey   = "k_ann_oauth", "k_ben"
	ruleGitHub, prov   = "github", "config:1"
	digestRule, search = "r_digest", "search"
)

func target(tool string) ToolTarget {
	return ToolTarget{Provider: prov, Server: ruleGitHub, Tool: tool}
}

func ruleKey(t *testing.T, st *Store, id, kind, owner string) {
	t.Helper()
	k := newTestKey(id, id, nowUTC()) // all have the same label
	k.Kind, k.Upstreams = kind, []string{ruleGitHub, testUpstream}
	if owner != "" {
		k.UserID = &owner
	}
	if err := st.CreateKey(t.Context(), k); err != nil {
		t.Fatal(err)
	}
}

// seedRuleKeys gives ann two static keys and an OAuth key, ben one key, and
// adds a key without an owner (testKeyID).
func seedRuleKeys(t *testing.T, st *Store) {
	t.Helper()
	for _, id := range []string{annID, benID} {
		if err := st.CreateUser(t.Context(), &User{ID: id, Username: id, CreatedAt: nowUTC()}); err != nil {
			t.Fatal(err)
		}
	}
	ruleKey(t, st, annKey, KeyKindStatic, annID)
	ruleKey(t, st, annOther, KeyKindStatic, annID)
	ruleKey(t, st, annOAuth, KeyKindOAuth, annID)
	ruleKey(t, st, benKey, KeyKindStatic, benID)
	ruleKey(t, st, testKeyID, KeyKindStatic, "")
}

func saveRule(t *testing.T, st *Store, r ToolRule, isNew bool) {
	t.Helper()
	r.CreatedAt = nowUTC()
	if err := st.SaveToolRule(t.Context(), &r, isNew); err != nil {
		t.Fatal(err)
	}
}

// wantMatch checks which rule lets the key call the tool; empty stands for none.
func wantMatch(t *testing.T, st *Store, keyID string, tool ToolTarget, want string) {
	t.Helper()
	got, err := st.MatchToolRule(t.Context(), keyID, tool, nil)
	if want == "" && errors.Is(err, ErrNotFound) && got == "" {
		return
	}
	if err != nil || got != want {
		t.Errorf("%s, %+v: rule %q, %v, want %q", keyID, tool, got, err, want)
	}
}

func TestToolRuleNeedsKeyAndExactToolInOneRule(t *testing.T) {
	st := openTest(t)
	seedRuleKeys(t, st)
	digest := []ToolTarget{target(search), target("list_issues"), target("list_pulls")}
	saveRule(t, st, ToolRule{ID: digestRule, UserID: annID, KeyIDs: []string{annKey, annOAuth}, Tools: digest}, true)
	saveRule(t, st, ToolRule{ID: "r_other", UserID: annID, KeyIDs: []string{annOther},
		Tools: []ToolTarget{target("issue_write")}}, true)
	for _, tool := range digest {
		wantMatch(t, st, annKey, tool, digestRule)
		wantMatch(t, st, annOAuth, tool, digestRule)
		wantMatch(t, st, annOther, tool, "") // same label, only in the other rule
		wantMatch(t, st, benKey, tool, "")
		wantMatch(t, st, testKeyID, tool, "")
		wantMatch(t, st, "k_unknown", tool, "")
	}
	wantMatch(t, st, annKey, target("issue_write"), "") // the key from one rule, the tool from another
	wantMatch(t, st, annOther, target("issue_write"), "r_other")
	for _, near := range []ToolTarget{
		target("searc"), target("search_"), target("Search"), target("%"), target("*"), target(""),
		{Provider: "config:2", Server: ruleGitHub, Tool: search},
		{Provider: "own:us_1:1", Server: ruleGitHub, Tool: search},
		{Provider: "", Server: ruleGitHub, Tool: search},
		{Provider: prov, Server: testUpstream, Tool: search},
	} {
		wantMatch(t, st, annKey, near, "")
	}
}

func TestAllKeysIsAnExplicitChoice(t *testing.T) {
	st := openTest(t)
	seedRuleKeys(t, st)
	every := []string{annKey, annOther, annOAuth}
	saveRule(t, st, ToolRule{ID: "r_each", UserID: annID, KeyIDs: every, Tools: []ToolTarget{target("a")}}, true)
	saveRule(t, st, ToolRule{ID: "r_all", UserID: annID, AllKeys: true, Tools: []ToolTarget{target("b")}}, true)
	saveRule(t, st, ToolRule{ID: "r_none", UserID: annID, Tools: []ToolTarget{target("c")}}, true)
	ruleKey(t, st, "k_future", KeyKindStatic, annID)
	for _, k := range every {
		wantMatch(t, st, k, target("a"), "r_each")
		wantMatch(t, st, k, target("b"), "r_all")
		wantMatch(t, st, k, target("c"), "")
	}
	wantMatch(t, st, "k_future", target("a"), "")
	wantMatch(t, st, "k_future", target("b"), "r_all")
	wantMatch(t, st, benKey, target("b"), "")
	wantMatch(t, st, testKeyID, target("b"), "")

	for _, k := range every {
		if err := st.RevokeKey(t.Context(), k, nowUTC()); err != nil {
			t.Fatal(err)
		}
		wantMatch(t, st, k, target("a"), "")
		wantMatch(t, st, k, target("b"), "")
		if err := st.DeleteRevokedKey(t.Context(), k, annID); err != nil {
			t.Fatal(err)
		}
	}
	rules, err := st.ListToolRules(t.Context(), annID)
	if err != nil || len(rules) != 3 || rules[0].AllKeys || len(rules[0].KeyIDs) != 0 {
		t.Fatalf("the rule without its last key: %+v, %v", rules, err)
	}
	wantMatch(t, st, "k_future", target("a"), "")
}

func TestToolRuleFollowsTheCurrentAccessOfTheKey(t *testing.T) {
	st := openTest(t)
	seedRuleKeys(t, st)
	saveRule(t, st, ToolRule{ID: digestRule, UserID: annID, AllKeys: true, Tools: []ToolTarget{target(search)}}, true)
	access := func(names ...string) {
		if err := st.UpdateKeyUpstreams(t.Context(), annKey, annID, names); err != nil {
			t.Fatal(err)
		}
	}
	access(testUpstream, "github2")
	wantMatch(t, st, annKey, target(search), "")
	access(ruleGitHub)
	wantMatch(t, st, annKey, target(search), digestRule)
	for _, off := range []bool{true, false} {
		if err := st.SetUserDisabled(t.Context(), annID, off, nowUTC()); err != nil {
			t.Fatal(err)
		}
		wantMatch(t, st, annKey, target(search), map[bool]string{false: digestRule}[off])
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	id, err := st.MatchToolRule(t.Context(), annKey, target(search), nil)
	if err == nil || errors.Is(err, ErrNotFound) || id != "" {
		t.Errorf("a store failure gave rule %q, %v", id, err)
	}
}

func TestToolRuleChangesApplyAtOnceAndSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.db")
	st, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	seedRuleKeys(t, st)
	rule := ToolRule{ID: digestRule, UserID: annID, Name: "digest", KeyIDs: []string{annKey},
		Tools: []ToolTarget{target(search), target("list")}}
	saveRule(t, st, rule, true)
	saveRule(t, st, ToolRule{ID: "r_overlap", UserID: annID, AllKeys: true, Tools: []ToolTarget{target(search)}}, true)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if st, err = Open(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	rules, err := st.ListToolRules(t.Context(), annID)
	if err != nil || len(rules) != 2 || rules[0].Name != "digest" || !slices.Equal(rules[0].KeyIDs, []string{annKey}) ||
		!slices.Equal(rules[0].Tools, []ToolTarget{target("list"), target(search)}) || !rules[1].AllKeys {
		t.Fatalf("after a restart: %+v, %v", rules, err)
	}
	wantMatch(t, st, annKey, target(search), digestRule)

	edited := *rules[0]
	edited.KeyIDs, edited.Tools = []string{annOther}, []ToolTarget{target("list")}
	saveRule(t, st, edited, false)
	wantMatch(t, st, annKey, target("list"), "")
	wantMatch(t, st, annOther, target("list"), digestRule)
	wantMatch(t, st, annKey, target(search), "r_overlap") // still covered by the other one

	if err := st.DeleteToolRule(t.Context(), annID, "r_overlap", rules[1].Revision, rules[1].Schedule); err != nil {
		t.Fatal(err)
	}
	wantMatch(t, st, annKey, target(search), "")
}

func TestToolRulesOfAnotherUserCannotBeChanged(t *testing.T) {
	st := openTest(t)
	seedRuleKeys(t, st)
	saveRule(t, st, ToolRule{ID: digestRule, UserID: annID, KeyIDs: []string{annKey},
		Tools: []ToolTarget{target(search)}}, true)
	const benRule = "r_ben"
	for name, r := range map[string]ToolRule{
		"a foreign rule":           {ID: digestRule, AllKeys: true},
		"an own rule, foreign key": {ID: benRule, KeyIDs: []string{annKey}},
		"an unowned key":           {ID: benRule, KeyIDs: []string{testKeyID}},
	} {
		r.UserID, r.Tools, r.CreatedAt = benID, []ToolTarget{target("x")}, nowUTC()
		if err := st.SaveToolRule(t.Context(), &r, r.ID == benRule); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", name, err)
		}
	}
	if err := st.DeleteToolRule(t.Context(), benID, digestRule, 1, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete a foreign rule: %v", err)
	}
	if rules, err := st.ListToolRules(t.Context(), benID); err != nil || len(rules) != 0 {
		t.Errorf("ben has rules %+v, %v", rules, err)
	}
	wantMatch(t, st, annKey, target(search), digestRule)
	wantMatch(t, st, annKey, target("x"), "")
}

func pendingFor(t *testing.T, st *Store, id string, now time.Time) {
	t.Helper()
	ch := newTestChallenge(id, "h", target(search).FullName(), now, now.Add(time.Minute))
	ch.KeyID, ch.Provider = annKey, prov
	if err := st.CreateChallenge(t.Context(), ch); err != nil {
		t.Fatal(err)
	}
}
