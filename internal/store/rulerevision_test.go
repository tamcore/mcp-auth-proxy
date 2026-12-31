package store

import (
	"errors"
	"testing"
)

func reviewedRule(t *testing.T, st *Store) *ToolRule {
	t.Helper()
	rules, err := st.ListToolRules(t.Context(), annID)
	if err != nil || len(rules) != 1 {
		t.Fatal(rules, err)
	}
	return rules[0]
}

func TestRuleReplacementChecksRevisionAtWrite(t *testing.T) {
	st := openTest(t)
	seedRuleKeys(t, st)
	saveRule(t, st, ToolRule{ID: digestRule, UserID: annID, AllKeys: true, Tools: []ToolTarget{target(search)}}, true)
	old, next := reviewedRule(t, st), reviewedRule(t, st)
	next.Tools = []ToolTarget{target(issueRead)}
	saveRule(t, st, *next, false)
	if err := st.SaveToolRule(t.Context(), old, false); !errors.Is(err, ErrChanged) {
		t.Errorf("stale edit: %v", err)
	}
	if err := st.DeleteToolRule(t.Context(), annID, old.ID, old.Revision, old.Schedule); !errors.Is(err, ErrChanged) {
		t.Errorf("stale delete: %v", err)
	}
	wantMatch(t, st, annKey, target(search), "")
	wantMatch(t, st, annKey, target(issueRead), digestRule)
}

func TestServerMoveInvalidatesRule(t *testing.T) {
	st := openTest(t)
	old, next := movingServer(t, st)
	rule := reviewedRule(t, st)
	if err := st.ReplaceUserUpstreamURL(t.Context(), old.ID, next); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveToolRule(t.Context(), rule, false); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale edit after server move: %v", err)
	}
}
