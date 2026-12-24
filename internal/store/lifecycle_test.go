package store

import (
	"database/sql"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tamcore/mcp-auth-proxy/migrations"
)

const otherKeyID = "k_other"

func statusOfChallenge(t *testing.T, st *Store, id string) string {
	t.Helper()
	ch, err := st.ChallengeByID(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return ch.Status
}

// seedPending creates two keys with one pending challenge each.
func seedPending(t *testing.T, now time.Time) *Store {
	t.Helper()
	st := openTest(t)
	for _, k := range []*Key{newTestKey(testKeyID, "h", now), newTestKey(otherKeyID, "h2", now)} {
		if err := st.CreateKey(t.Context(), k); err != nil {
			t.Fatal(err)
		}
	}
	c1 := newTestChallenge("c1", "h1", "t", now, now.Add(time.Minute))
	c2 := newTestChallenge("c_other", "h2", "t", now, now.Add(time.Minute))
	c2.KeyID = otherKeyID
	for _, c := range []*Challenge{c1, c2} {
		if err := st.CreateChallenge(t.Context(), c); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func TestAuthorizationChangesSupersedeThePendingChallenge(t *testing.T) {
	now := nowUTC()
	sess := &Session{KeyID: testKeyID, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: OriginApprove}
	grant := func(challengeID string) func(*Store) error {
		return func(s *Store) error { return s.GrantSession(t.Context(), sess, challengeID) }
	}
	end := func(s *Store) error { return s.EndSession(t.Context(), testKeyID) }
	revoke := func(s *Store) error { return s.RevokeKey(t.Context(), testKeyID, now) }
	for name, tc := range map[string]struct {
		change func(*Store) error
		want   string
	}{
		"grant without a challenge": {grant(""), ChallengeSuperseded},
		"grant for the challenge":   {grant("c1"), ChallengeApproved},
		"end session":               {end, ChallengeSuperseded},
		"revoke":                    {revoke, ChallengeSuperseded},
	} {
		t.Run(name, func(t *testing.T) {
			st := seedPending(t, now)
			for range 2 { // repeating the action keeps the outcome
				if err := tc.change(st); err != nil && !errors.Is(err, ErrNotPending) {
					t.Fatal(err)
				}
				if got := statusOfChallenge(t, st, "c1"); got != tc.want {
					t.Fatalf("status %q, want %q", got, tc.want)
				}
			}
			if got := statusOfChallenge(t, st, "c_other"); got != ChallengePending {
				t.Fatalf("the other key's challenge became %q", got)
			}
		})
	}
}

func TestGrantForADecidedChallengeGrantsNothing(t *testing.T) {
	now := nowUTC()
	st := seedPending(t, now)
	if err := st.ResolveChallenge(t.Context(), "c1", ChallengeDenied); err != nil {
		t.Fatal(err)
	}
	sess := &Session{KeyID: testKeyID, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: OriginOTP}
	if err := st.GrantSession(t.Context(), sess, "c1"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("want ErrNotPending, got %v", err)
	}
	if _, err := st.GetSession(t.Context(), testKeyID, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a denied challenge granted a session: %v", err)
	}
}

func TestFailedGrantKeepsTheChallengePending(t *testing.T) {
	now := nowUTC()
	st := seedPending(t, now)
	sess := &Session{KeyID: "k_unknown", CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: OriginOTP}
	if err := st.GrantSession(t.Context(), sess, "c1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	if got := statusOfChallenge(t, st, "c1"); got != ChallengePending {
		t.Fatalf("a rolled-back grant left the challenge %q", got)
	}
}

func TestNoChallengeWhileASessionIsLive(t *testing.T) {
	now := nowUTC()
	st := seedPending(t, now)
	sess := &Session{KeyID: testKeyID, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: OriginApprove}
	if err := st.GrantSession(t.Context(), sess, ""); err != nil {
		t.Fatal(err)
	}
	next := newTestChallenge("c2", "h", "t", now, now.Add(time.Minute))
	if err := st.CreateChallenge(t.Context(), next); !errors.Is(err, ErrSessionLive) {
		t.Fatalf("want ErrSessionLive, got %v", err)
	}
	later := now.Add(2 * time.Hour)
	next = newTestChallenge("c3", "h", "t", later, later.Add(time.Minute))
	if err := st.CreateChallenge(t.Context(), next); err != nil {
		t.Fatalf("after the session expired: %v", err)
	}
}

func TestSupersededMigrationKeepsChallenges(t *testing.T) {
	const name = "0014_superseded_challenges.sql"
	all, old := migrations.FS(), fstest.MapFS{}
	entries, err := fs.ReadDir(all, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() >= name {
			continue
		}
		data, err := fs.ReadFile(all, e.Name())
		if err != nil {
			t.Fatal(err)
		}
		old[e.Name()] = &fstest.MapFile{Data: data}
	}
	path := filepath.Join(t.TempDir(), "proxy.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatal(err)
	}
	st := &Store{db: db, path: path}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	now := nowUTC()
	if err := st.CreateKey(t.Context(), newTestKey(testKeyID, "h", now)); err != nil {
		t.Fatal(err)
	}
	statuses := []string{ChallengePending, ChallengeApproved, ChallengeDenied, ChallengeExhausted}
	for _, s := range statuses {
		insertChallenges(t, st, []seedChallenge{{"c_" + s, testKeyID, s, now}})
	}
	if err := st.Migrate(t.Context(), all); err != nil {
		t.Fatal(err)
	}
	for _, s := range statuses {
		if got := statusOfChallenge(t, st, "c_"+s); got != s {
			t.Errorf("%s became %q", s, got)
		}
	}
	if err := st.EndSession(t.Context(), testKeyID); err != nil {
		t.Fatal(err)
	}
	if got := statusOfChallenge(t, st, "c_"+ChallengePending); got != ChallengeSuperseded {
		t.Errorf("after the migration: %q", got)
	}
}
