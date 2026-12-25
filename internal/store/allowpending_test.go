package store

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

const alwaysRule = "r_always"

func draftFor(owner string, now time.Time) ToolRule {
	return ToolRule{ID: alwaysRule, UserID: owner, Name: "always", CreatedAt: now}
}

func TestAllowPendingToolAddsOneNarrowRuleWithoutASession(t *testing.T) {
	st, now := openTest(t), nowUTC()
	seedRuleKeys(t, st)
	saveRule(t, st, ToolRule{ID: digestRule, UserID: annID, KeyIDs: []string{annKey, annOther},
		Tools: []ToolTarget{target("list")}}, true)
	pendingFor(t, st, "c1", now)
	draft := draftFor(annID, now)
	draft.AllKeys, draft.Tools = true, []ToolTarget{target("list"), target("write")} // never taken over
	id, err := st.AllowPendingTool(t.Context(), "c1", target(search), draft)
	if err != nil || id != alwaysRule {
		t.Fatalf("rule %q, %v", id, err)
	}
	rules, err := st.ListToolRules(t.Context(), annID)
	if err != nil || len(rules) != 2 || rules[1].AllKeys || !slices.Equal(rules[1].KeyIDs, []string{annKey}) ||
		!slices.Equal(rules[1].Tools, []ToolTarget{target(search)}) || len(rules[0].Tools) != 1 {
		t.Fatalf("rules: %+v, %v", rules, err)
	}
	wantMatch(t, st, annOther, target(search), "")
	if _, err := st.SessionFor(t.Context(), annKey, Scope{}, now); !errors.Is(err, ErrNotFound) {
		t.Errorf("a session started: %v", err)
	}
	if got := statusOfChallenge(t, st, "c1"); got != ChallengeApproved {
		t.Errorf("the request is %s", got)
	}

	pendingFor(t, st, "c2", now)
	again := draftFor(annID, now)
	again.ID = "r_duplicate"
	if id, err = st.AllowPendingTool(t.Context(), "c2", target(search), again); err != nil || id != alwaysRule {
		t.Errorf("a covered tool: rule %q, %v, want the existing one", id, err)
	}
	if rules, err = st.ListToolRules(t.Context(), annID); err != nil || len(rules) != 2 {
		t.Errorf("a duplicate rule: %d, %v", len(rules), err)
	}
}

// refusedAllow is an AllowPendingTool of c1 that must change nothing.
type refusedAllow struct {
	tool   ToolTarget
	owner  string
	after  time.Duration
	before func(*Store) error
	want   error
	status string
}

func (tc refusedAllow) run(t *testing.T) {
	st, now := openTest(t), nowUTC()
	seedRuleKeys(t, st)
	pendingFor(t, st, "c1", now)
	if tc.before != nil {
		if err := tc.before(st); err != nil {
			t.Fatal(err)
		}
	}
	id, err := st.AllowPendingTool(t.Context(), "c1", tc.tool, draftFor(tc.owner, now.Add(tc.after)))
	if err == nil || id != "" || tc.want != nil && !errors.Is(err, tc.want) {
		t.Errorf("rule %q, %v, want %v", id, err, tc.want)
	}
	for _, owner := range []string{annID, benID} {
		if rules, err := st.ListToolRules(t.Context(), owner); err != nil || len(rules) != 0 {
			t.Errorf("%s has rules %+v, %v", owner, rules, err)
		}
	}
	want := ChallengePending
	if tc.status != "" {
		want = tc.status
	}
	if got := statusOfChallenge(t, st, "c1"); got != want {
		t.Errorf("the request is %s, want %s", got, want)
	}
}

func TestAllowPendingToolRefusalsChangeNothing(t *testing.T) {
	replaced := target(search)
	replaced.Provider = "own:us_1:1"
	unbound := target(search)
	unbound.Provider = ""
	for name, tc := range map[string]refusedAllow{
		"another user":    {tool: target(search), owner: benID, want: ErrNotFound},
		"another tool":    {tool: target("list"), owner: annID, want: ErrNotFound},
		"replaced server": {tool: replaced, owner: annID, want: ErrNotFound},
		"no server":       {tool: unbound, owner: annID, want: ErrNotFound},
		"expired":         {tool: target(search), owner: annID, after: time.Minute, want: ErrNotPending},
		"server access ended": {tool: target(search), owner: annID, want: ErrNotFound,
			before: func(st *Store) error { return st.UpdateKeyUpstreams(t.Context(), annKey, annID, nil) }},
		"revoked key": {tool: target(search), owner: annID, want: ErrNotPending, status: ChallengeSuperseded,
			before: func(st *Store) error { return st.RevokeKey(t.Context(), annKey, nowUTC()) }},
		"denied": {tool: target(search), owner: annID, want: ErrNotPending, status: ChallengeDenied,
			before: func(st *Store) error { return st.ResolveChallenge(t.Context(), "c1", ChallengeDenied) }},
		"failed write": {tool: target(search), owner: annID, before: func(st *Store) error {
			_, err := st.db.ExecContext(t.Context(), `CREATE TRIGGER full BEFORE INSERT ON tool_rule_tools
BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
			return err
		}},
	} {
		t.Run(name, tc.run)
	}
}

func TestCompetingDecisionsHaveOneWinner(t *testing.T) {
	for range 20 {
		st, now := openTest(t), nowUTC()
		seedRuleKeys(t, st)
		pendingFor(t, st, "c1", now)
		sess := &Session{KeyID: annKey, Scope: AllServers(),
			CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: OriginApprove}
		allow := func() error {
			_, err := st.AllowPendingTool(t.Context(), "c1", target(search), draftFor(annID, now))
			return err
		}
		errs := make([]error, 4)
		var wg sync.WaitGroup
		for i, decide := range []func() error{allow, allow,
			func() error { return st.GrantSession(t.Context(), sess, Grant{ChallengeID: "c1"}) },
			func() error { return st.ResolveChallenge(t.Context(), "c1", ChallengeDenied) },
		} {
			wg.Go(func() { errs[i] = decide() })
		}
		wg.Wait()
		won := -1
		for i, err := range errs {
			switch {
			case err == nil && won < 0:
				won = i
			case !errors.Is(err, ErrNotPending):
				t.Fatalf("decisions: %v", errs)
			}
		}
		rules, err := st.ListToolRules(t.Context(), annID)
		if err != nil || len(rules) != map[int]int{0: 1, 1: 1}[won] {
			t.Fatalf("winner %d left %d rules, %v", won, len(rules), err)
		}
		if _, err := st.SessionFor(t.Context(), annKey, Scope{}, now); (err == nil) != (won == 2) {
			t.Fatalf("winner %d, session: %v", won, err)
		}
	}
}
