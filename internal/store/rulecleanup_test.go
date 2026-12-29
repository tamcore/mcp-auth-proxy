package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

const annOld, annLive, benOld = "k_ann_old", "k_ann_live", "k_ben_old"

// seedOldOAuthKeys adds a forgotten OAuth key for ann and for ben, with a rule
// that selects only this key, and an old one of ann with a valid token.
func seedOldOAuthKeys(t *testing.T, st *Store, now time.Time) {
	t.Helper()
	seedRuleKeys(t, st)
	old := now.AddDate(-1, 0, 0)
	for id, owner := range map[string]string{annOld: annID, benOld: benID, annLive: annID} {
		k := newTestKey(id, id, old)
		k.Kind, k.Upstreams, k.UserID = KeyKindOAuth, []string{ruleGitHub}, &owner
		if id != annLive {
			k.RevokedAt = &old
		}
		if err := st.CreateKey(t.Context(), k); err != nil {
			t.Fatal(err)
		}
		if id != annLive {
			saveRule(t, st, ToolRule{ID: "r_" + owner, UserID: owner, KeyIDs: []string{id},
				Tools: []ToolTarget{target(search)}}, true)
		}
	}
	if err := st.CreateAccessToken(t.Context(), &AccessToken{TokenHash: "t", KeyID: annLive, ClientID: "c",
		ExpiresAt: now.Add(time.Hour), CreatedAt: old}); err != nil {
		t.Fatal(err)
	}
}

// wantNoSelection checks that the old keys are gone and that their rules cover
// no other key.
func wantNoSelection(t *testing.T, st *Store, when string) {
	t.Helper()
	for _, id := range []string{annOld, benOld} {
		if _, err := st.KeyByID(t.Context(), id); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %s: %v, want it removed", when, id, err)
		}
	}
	for _, owner := range []string{annID, benID} {
		rules, err := st.ListToolRules(t.Context(), owner)
		if err != nil || len(rules) != 1 || rules[0].AllKeys || len(rules[0].KeyIDs) != 0 ||
			rules[0].Revision != 2 {
			t.Errorf("%s: rules of %s: %+v, %v", when, owner, rules, err)
		}
	}
	for _, id := range []string{annLive, annKey, annOAuth, benKey} {
		wantMatch(t, st, id, target(search), "")
	}
}

func TestCleanupOfAKeyKeepsItsRuleNarrow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.db")
	st, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := nowUTC()
	seedOldOAuthKeys(t, st, now)
	exec := func(query string) {
		t.Helper()
		if _, err := st.db.ExecContext(t.Context(), query); err != nil {
			t.Fatal(err)
		}
	}
	keys := countRows(t, st, "keys")

	exec(`CREATE TRIGGER refuse BEFORE DELETE ON keys WHEN OLD.id = '` + benOld + `'
BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	if err := st.RemoveExpired(t.Context(), now, now, testCodeTTL); err == nil {
		t.Fatal("the cleanup did not fail")
	}
	if k, r := countRows(t, st, "keys"), countRows(t, st, "tool_rule_keys"); k != keys || r != 2 {
		t.Errorf("after a failed cleanup: %d keys, %d selections, want %d and 2", k, r, keys)
	}
	exec(`DROP TRIGGER refuse`)
	removeExpired(t, st, now, now)
	wantNoSelection(t, st, "after the cleanup")

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if st, err = Open(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	wantNoSelection(t, st, "after a restart")
}
