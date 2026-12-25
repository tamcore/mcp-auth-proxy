package store

import (
	"database/sql"
	"errors"
	"fmt"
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
	sess := &Session{KeyID: testKeyID, Scope: AllServers(),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: OriginApprove}
	grant := func(challengeID string) func(*Store) error {
		return func(s *Store) error { return s.GrantSession(t.Context(), sess, Grant{ChallengeID: challengeID}) }
	}
	end := func(s *Store) error { return s.EndSessions(t.Context(), testKeyID, now) }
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
	sess := &Session{KeyID: testKeyID, Scope: AllServers(),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: OriginOTP}
	if err := st.GrantSession(t.Context(), sess, Grant{ChallengeID: "c1"}); !errors.Is(err, ErrNotPending) {
		t.Fatalf("want ErrNotPending, got %v", err)
	}
	if _, err := st.SessionFor(t.Context(), testKeyID, Scope{}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a denied challenge granted a session: %v", err)
	}
}

func TestFailedGrantKeepsTheChallengePending(t *testing.T) {
	now := nowUTC()
	st := seedPending(t, now)
	// Revoked without the usual cleanup, so that the grant fails after the approval.
	if _, err := st.db.ExecContext(t.Context(), `UPDATE keys SET revoked_at = ? WHERE id = ?`,
		FormatTime(now), testKeyID); err != nil {
		t.Fatal(err)
	}
	sess := &Session{KeyID: testKeyID, Scope: AllServers(),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: OriginOTP}
	if err := st.GrantSession(t.Context(), sess, Grant{ChallengeID: "c1"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	if got := statusOfChallenge(t, st, "c1"); got != ChallengePending {
		t.Fatalf("a rolled-back grant left the challenge %q", got)
	}
}

func TestNoChallengeWhileASessionIsLive(t *testing.T) {
	now := nowUTC()
	st := seedPending(t, now)
	sess := &Session{KeyID: testKeyID, Scope: AllServers(),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: OriginApprove}
	if err := st.GrantSession(t.Context(), sess, Grant{}); err != nil {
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

// openBefore opens a database that has only the migrations before name.
func openBefore(t *testing.T, path, name string) *Store {
	t.Helper()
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
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatal(err)
	}
	st := &Store{db: db, path: path}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	return st
}

// upgradeCase is one key of a database from before migration 0014. Times are
// offsets from the test's start; a zero grant means no session.
type upgradeCase struct {
	status                string
	asked, deadline       time.Duration
	granted, sessionUntil time.Duration
	revoked               time.Duration // zero for an active key
	want                  string
}

func TestUpgradeReconcilesPendingRequestsWithSessions(t *testing.T) {
	const minute, ns = time.Minute, time.Nanosecond
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) // whole seconds have no fraction in the text
	cases := map[string]upgradeCase{
		"live-session":         {ChallengePending, 1 * minute, 4 * minute, 2 * minute, 60 * minute, 0, ChallengeSuperseded},
		"one-off-ended":        {ChallengePending, 1 * minute, 4 * minute, 2 * minute, 3 * minute, 0, ChallengeSuperseded},
		"asked-during-session": {ChallengePending, 2 * minute, 5 * minute, 1 * minute, 60 * minute, 0, ChallengeSuperseded},
		"grant-last-instant":   {ChallengePending, 1 * minute, 4 * minute, 4*minute - ns, 9 * minute, 0, ChallengeSuperseded},
		"grant-at-deadline":    {ChallengePending, 1 * minute, 4 * minute, 4 * minute, 60 * minute, 0, ChallengeExhausted},
		"asked-last-instant":   {ChallengePending, 2*minute - ns, 5 * minute, 1 * minute, 2 * minute, 0, ChallengeSuperseded},
		"asked-after-session":  {ChallengePending, 2 * minute, 5 * minute, 1 * minute, 2 * minute, 0, ChallengeExhausted},
		"no-session":           {ChallengePending, 1 * minute, 4 * minute, 0, 0, 0, ChallengeExhausted},
		"revoked-while-open":   {ChallengePending, 1 * minute, 4 * minute, 0, 0, 2 * minute, ChallengeSuperseded},
		"revoked-at-deadline":  {ChallengePending, 1 * minute, 4 * minute, 0, 0, 4 * minute, ChallengeExhausted},
		"asked-after-revoke":   {ChallengePending, 2 * minute, 5 * minute, 0, 0, 1 * minute, ChallengeSuperseded},
		"approved":             {ChallengeApproved, 1 * minute, 4 * minute, 2 * minute, 60 * minute, 0, ChallengeApproved},
		"denied":               {ChallengeDenied, 1 * minute, 4 * minute, 2 * minute, 60 * minute, 0, ChallengeDenied},
		"expired":              {ChallengeExhausted, 1 * minute, 4 * minute, 2 * minute, 60 * minute, 0, ChallengeExhausted},
	}
	path := filepath.Join(t.TempDir(), "proxy.db")
	old := openBefore(t, path, "0014_superseded_challenges.sql")
	seedUpgrade(t, old, start, cases)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the first open upgrades, the second is a plain restart
		st, err := Open(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		for name, tc := range cases {
			if got := statusOfChallenge(t, st, "c_"+name); got != tc.want {
				t.Errorf("%s: status %q, want %q", name, got, tc.want)
			}
		}
		assertUpgradedView(t, st, start)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func seedUpgrade(t *testing.T, st *Store, start time.Time, cases map[string]upgradeCase) {
	t.Helper()
	owner := statsOwner
	if err := st.CreateUser(t.Context(), &User{ID: owner, Username: "up", CreatedAt: start}); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.db.ExecContext(t.Context(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	at := func(d time.Duration) string { return FormatTime(start.Add(d)) }
	for name, tc := range cases {
		k := newTestKey("k_"+name, "h_"+name, start)
		k.UserID = &owner
		if err := st.CreateKey(t.Context(), k); err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO challenges (id, key_id, otp_hash, tool_name, status, attempts, created_at, expires_at)
VALUES (?, ?, 'h', 't', ?, 0, ?, ?)`, "c_"+name, k.ID, tc.status, at(tc.asked), at(tc.deadline))
		if tc.revoked != 0 {
			exec(`UPDATE keys SET revoked_at = ? WHERE id = ?`, at(tc.revoked), k.ID)
		}
		if tc.granted != 0 {
			exec(`INSERT INTO sessions (key_id, created_at, expires_at, origin) VALUES (?, ?, ?, 'approve')`,
				k.ID, at(tc.granted), at(tc.sessionUntil))
		}
	}
}

// assertUpgradedView checks what the portal and the admin page read, at a time
// when the shorter one-off session is over.
func assertUpgradedView(t *testing.T, st *Store, start time.Time) {
	t.Helper()
	now := start.Add(3*time.Minute + time.Second)
	pending, err := st.PendingChallengesForUser(t.Context(), statsOwner, now)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, p := range pending {
		got[p.ID] = true
	}
	if len(got) != 0 { // migration 0022 ends open requests
		t.Errorf("open requests on the portal: %v", got)
	}
	stats, err := st.ActivityStats(t.Context(), now, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	a := stats.Users[statsOwner]
	if a.Pending != 0 || a.Superseded != 7 || a.Expired != 5 || a.Granted != 1 || a.Denied != 1 {
		t.Errorf("activity counts: %+v", a)
	}
}

// addClientToken gives the key an access token of a registered OAuth client.
func addClientToken(t *testing.T, st *Store, now time.Time) {
	t.Helper()
	if err := st.UpsertOAuthClient(t.Context(), &OAuthClient{ClientID: "c_removed", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	tok := &AccessToken{TokenHash: "th", KeyID: testKeyID, ClientID: "c_removed",
		ExpiresAt: now.Add(time.Hour), CreatedAt: now}
	if err := st.CreateAccessToken(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
}

func TestPastDeadlineStaysExpiredAcrossTransitions(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 678_901_234, time.UTC)
	deadline := start.Add(time.Minute) // set by seedPending
	for name, change := range map[string]func(*Store, time.Time) error{
		"new request": func(s *Store, now time.Time) error {
			return s.CreateChallenge(t.Context(), newTestChallenge("c2", "h", "t", now, now.Add(time.Minute)))
		},
		"grant": func(s *Store, now time.Time) error {
			return s.GrantSession(t.Context(), &Session{KeyID: testKeyID, Scope: AllServers(), CreatedAt: now,
				ExpiresAt: now.Add(time.Hour), Origin: OriginApprove}, Grant{})
		},
		"end session": func(s *Store, now time.Time) error { return s.EndSessions(t.Context(), testKeyID, now) },
		"revoke":      func(s *Store, now time.Time) error { return s.RevokeKey(t.Context(), testKeyID, now) },
		"client removed": func(s *Store, now time.Time) error {
			return s.PruneOAuthClients(t.Context(), []string{}, now)
		},
	} {
		for _, tc := range []struct {
			name string
			now  time.Time
			want string
		}{
			{"live", deadline.Add(-time.Second), ChallengeSuperseded},
			{"last instant before", deadline.Add(-time.Nanosecond), ChallengeSuperseded},
			{"at the deadline", deadline, ChallengeExhausted},
			{"first instant after", deadline.Add(time.Nanosecond), ChallengeExhausted},
			{"past the deadline", deadline.Add(time.Second), ChallengeExhausted},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				st := seedPending(t, start)
				addClientToken(t, st, start)
				if err := change(st, tc.now); err != nil {
					t.Fatal(err)
				}
				if got := statusOfChallenge(t, st, "c1"); got != tc.want {
					t.Fatalf("status %q, want %q", got, tc.want)
				}
			})
		}
	}
}

func TestGrantNeedsAChallengeOfTheSameKey(t *testing.T) {
	now := nowUTC()
	st := seedPending(t, now) // c1 of testKeyID, c_other of otherKeyID
	for i, id := range []string{testKeyID, otherKeyID} {
		owner := &User{ID: fmt.Sprintf("u_%d", i), Username: fmt.Sprintf("user%d", i), CreatedAt: now}
		if err := st.CreateUser(t.Context(), owner); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.ExecContext(t.Context(), `UPDATE keys SET user_id = ? WHERE id = ?`, owner.ID, id); err != nil {
			t.Fatal(err)
		}
	}
	sess := &Session{KeyID: otherKeyID, Scope: AllServers(),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: OriginOTP}
	if err := st.GrantSession(t.Context(), sess, Grant{ChallengeID: "c1"}); !errors.Is(err, ErrNotPending) {
		t.Fatalf("want ErrNotPending for another key's challenge, got %v", err)
	}
	for id, key := range map[string]string{"c1": testKeyID, "c_other": otherKeyID} {
		if got := statusOfChallenge(t, st, id); got != ChallengePending {
			t.Errorf("%s became %q", id, got)
		}
		if _, err := st.SessionFor(t.Context(), key, Scope{}, now); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s got a session: %v", key, err)
		}
	}
	if err := st.GrantSession(t.Context(), sess, Grant{ChallengeID: "c_other"}); err != nil {
		t.Fatal(err)
	}
	if got := statusOfChallenge(t, st, "c_other"); got != ChallengeApproved {
		t.Errorf("the matching challenge is %q", got)
	}
	if got := statusOfChallenge(t, st, "c1"); got != ChallengePending {
		t.Errorf("the grant changed the other key's challenge to %q", got)
	}
	if _, err := st.SessionFor(t.Context(), testKeyID, Scope{}, now); !errors.Is(err, ErrNotFound) {
		t.Errorf("the grant authorized the other key: %v", err)
	}
}
