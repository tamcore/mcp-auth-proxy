package store

import (
	"errors"
	"testing"
	"time"
)

func movingServer(t *testing.T, st *Store) (old, next *UserUpstream) {
	t.Helper()
	seedRuleKeys(t, st)
	old = &UserUpstream{ID: "us_before", UserID: annID, Name: ruleGitHub, URL: "https://before.example/mcp"}
	next = &UserUpstream{ID: "us_after", UserID: annID, Name: ruleGitHub, URL: "https://after.example/mcp"}
	if err := st.CreateUserUpstream(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	cfg := old.Config()
	saveRule(t, st, ToolRule{ID: digestRule, UserID: annID, KeyIDs: []string{annKey},
		Tools: []ToolTarget{{Provider: cfg.Provider(), Server: ruleGitHub, Tool: search}, target("configured")},
		Patterns: []ToolPattern{
			{Provider: cfg.Provider(), Server: ruleGitHub, Pattern: lists},
			{Provider: cfg.Provider(), Server: ruleGitHub, Pattern: issueRead, Conditions: mcpRepos},
		}}, true)
	return old, next
}

func TestMoveServerKeepsRuleScope(t *testing.T) {
	st := openTest(t)
	old, next := movingServer(t, st)
	if err := st.ReplaceUserUpstreamURL(t.Context(), old.ID, next); err != nil {
		t.Fatal(err)
	}
	before, after := old.Config(), next.Config()
	for _, name := range []string{search, "list_new"} {
		tool := ToolTarget{Provider: after.Provider(), Server: ruleGitHub, Tool: name}
		wantMatch(t, st, annKey, tool, digestRule)
		wantMatch(t, st, annOther, tool, "")
		tool.Provider = before.Provider()
		wantMatch(t, st, annKey, tool, "")
	}
	wantMatch(t, st, annKey, target("configured"), digestRule)
	read := ToolTarget{Provider: after.Provider(), Server: ruleGitHub, Tool: issueRead}
	wantMatch(t, st, annKey, read, "")
	if id, err := st.MatchToolRule(t.Context(), annKey, read, callWith(mcpArgs)); err != nil || id != digestRule {
		t.Errorf("matching call: %q, %v", id, err)
	}
	if _, err := st.MatchToolRule(t.Context(), annKey, read, callWith(mixedArgs)); !errors.Is(err, ErrNotFound) {
		t.Errorf("condition lost: %v", err)
	}
}

func TestMoveServerRollsBackOnRuleFailure(t *testing.T) {
	st := openTest(t)
	old, next := movingServer(t, st)
	cfg := old.Config()
	now := nowUTC()
	ch := newTestChallenge("c_rollback", "hash", ruleGitHub+NamespaceSep+search, now, now.Add(time.Minute))
	ch.KeyID, ch.Server, ch.Provider = annOther, ruleGitHub, cfg.Provider()
	if err := st.CreateChallenge(t.Context(), ch); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().ExecContext(t.Context(), `CREATE TRIGGER stop_move BEFORE UPDATE ON tool_rule_conditions
BEGIN SELECT RAISE(ABORT, 'full'); END`); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceUserUpstreamURL(t.Context(), old.ID, next); err == nil {
		t.Fatal("expected the move to fail")
	}
	if _, url, err := st.UserUpstreamURL(t.Context(), annID, old.ID); err != nil || url != old.URL {
		t.Error("failed move changed the endpoint")
	}
	if got, err := st.PendingChallenge(t.Context(), annOther, now); err != nil || got.ID != ch.ID {
		t.Error("failed move closed the request")
	}
	wantMatch(t, st, annKey, ToolTarget{Provider: cfg.Provider(), Server: ruleGitHub, Tool: search}, digestRule)
}

func TestMoveServerKeepsSessionDeadlineAndRetiresPendingCode(t *testing.T) {
	st, now := openTest(t), nowUTC()
	old, next := movingServer(t, st)
	before, after := old.Config(), next.Config()
	sess := Session{KeyID: annOAuth, Scope: Scope{Provider: before.Provider(), Server: ruleGitHub},
		CreatedAt: now, ExpiresAt: now.Add(time.Minute), Origin: OriginOTP}
	if err := st.GrantSession(t.Context(), &sess, Grant{}); err != nil {
		t.Fatal(err)
	}
	ch := newTestChallenge("c_move", "hash", ruleGitHub+NamespaceSep+search, now, sess.ExpiresAt)
	ch.KeyID, ch.Server, ch.Provider = annOther, ruleGitHub, before.Provider()
	if err := st.CreateChallenge(t.Context(), ch); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceUserUpstreamURL(t.Context(), old.ID, next); err != nil {
		t.Fatal(err)
	}
	scope := Scope{Provider: after.Provider(), Server: ruleGitHub}
	got, err := st.SessionFor(t.Context(), annOAuth, scope, now)
	if err != nil || got.Origin != sess.Origin || !got.ExpiresAt.Equal(sess.ExpiresAt) {
		t.Fatalf("moved session: %+v, %v", got, err)
	}
	if _, err := st.SessionFor(t.Context(), annOAuth, sess.Scope, now); !errors.Is(err, ErrNotFound) {
		t.Error("old provider still has a session")
	}
	if got, err := st.ChallengeByID(t.Context(), ch.ID); err != nil || got.Status != ChallengeSuperseded {
		t.Error("old code was not superseded")
	}
	fresh := newTestChallenge("c_next", "new", ch.ToolName, now, ch.ExpiresAt)
	fresh.KeyID, fresh.Server, fresh.Provider = annOther, ruleGitHub, after.Provider()
	if got, err := st.OpenChallenge(t.Context(), fresh, 30*time.Second); err != nil || got != fresh {
		t.Errorf("next call did not get a fresh request: %v", err)
	}
}
