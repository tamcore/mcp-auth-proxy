package store

import (
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"
)

const testCodeTTL = 10 * time.Minute

func countRows(t *testing.T, st *Store, table string) int {
	t.Helper()
	var n int
	if err := st.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func removeExpired(t *testing.T, st *Store, now, since time.Time) {
	t.Helper()
	if err := st.RemoveExpired(t.Context(), now, since, testCodeTTL); err != nil {
		t.Fatal(err)
	}
}

func TestStaticKeysAreNeverCleanedUp(t *testing.T) {
	st := openTest(t)
	now := nowUTC()
	old := now.AddDate(-1, 0, 0)
	active, revoked := newTestKey("k_active", "h1", old), newTestKey("k_revoked", "h2", old)
	revoked.RevokedAt = &old
	for _, k := range []*Key{active, revoked} {
		if err := st.CreateKey(t.Context(), k); err != nil {
			t.Fatal(err)
		}
	}
	removeExpired(t, st, now, now)
	if k, err := st.KeyByID(t.Context(), active.ID); err != nil || k.Revoked() {
		t.Errorf("unused static key: %+v, %v", k, err)
	}
	if _, err := st.KeyByID(t.Context(), revoked.ID); err != nil {
		t.Errorf("revoked static key: %v", err)
	}
}

func TestOAuthKeyCleanupFollowsTokenAndUse(t *testing.T) {
	st := openTest(t)
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	since := now.AddDate(0, 0, -30)
	old := now.AddDate(0, 0, -60)
	recent, future := now.AddDate(0, 0, -1), now.Add(time.Nanosecond)
	for id, tc := range map[string]struct {
		created   time.Time
		expires   *time.Time
		used      *time.Time
		wantFound bool
		wantLive  bool
	}{
		"k_valid":        {old, &future, nil, true, true},
		"k_new":          {now.Add(-testCodeTTL), nil, nil, true, true},
		"k_expired":      {recent, &recent, &recent, true, false},
		"k_used_lately":  {old, &recent, &recent, true, false},
		"k_unused":       {old, &recent, nil, false, false},
		"k_used_earlier": {old, nil, &old, false, false},
	} {
		k := newTestKey(id, "h_"+id, tc.created)
		k.Kind = KeyKindOAuth
		if err := st.CreateKey(t.Context(), k); err != nil {
			t.Fatal(err)
		}
		if tc.expires != nil {
			if err := st.CreateAccessToken(t.Context(), &AccessToken{TokenHash: "t_" + id, KeyID: id, ClientID: "c",
				ExpiresAt: *tc.expires, CreatedAt: tc.created}); err != nil {
				t.Fatal(err)
			}
		}
		if tc.used != nil {
			if err := st.MarkKeyUsed(t.Context(), id, *tc.used); err != nil {
				t.Fatal(err)
			}
		}
		removeExpired(t, st, now, since)
		got, err := st.KeyByID(t.Context(), id)
		if err != nil && !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		if found := err == nil; found != tc.wantFound || found && got.Revoked() == tc.wantLive {
			t.Errorf("%s: found %v, want %v; key %+v, want live %v", id, found, tc.wantFound, got, tc.wantLive)
		}
	}
	if n := countRows(t, st, "access_tokens"); n != 1 {
		t.Errorf("%d tokens left, want the valid one", n)
	}
}

func TestUnusedKeyLosesItsSessionAndOpenRequest(t *testing.T) {
	st := openTest(t)
	now := nowUTC()
	k := newTestKey(testKeyID, "h", now.Add(-2*time.Hour))
	k.Kind = KeyKindOAuth
	if err := st.CreateKey(t.Context(), k); err != nil {
		t.Fatal(err)
	}
	sess := &Session{KeyID: k.ID, Scope: AllServers(),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: OriginApprove}
	if err := st.GrantSession(t.Context(), sess, Grant{}); err != nil {
		t.Fatal(err)
	}
	later := now.Add(time.Second) // the request is newer than the session
	if _, err := st.db.ExecContext(t.Context(), `INSERT INTO challenges
    (id, key_id, otp_hash, tool_name, status, attempts, created_at, expires_at)
VALUES ('c1', ?, 'h', 't', ?, 0, ?, ?)`, k.ID, ChallengePending, FormatTime(later),
		FormatTime(later.Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	removeExpired(t, st, now, now.Add(-time.Hour))
	if _, err := st.SessionFor(t.Context(), k.ID, Scope{}, now); !errors.Is(err, ErrNotFound) {
		t.Errorf("the session of the revoked key: %v", err)
	}
	if n := countRows(t, st, "sessions"); n != 0 {
		t.Errorf("%d sessions left", n)
	}
	ch, err := st.ChallengeByID(t.Context(), "c1")
	if err != nil || ch.Status != ChallengeSuperseded {
		t.Errorf("request of the revoked key: %+v, %v", ch, err)
	}
}

func TestRequestCountsAndCleanupShareTheCutoff(t *testing.T) {
	st := openTest(t)
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	since := now.Add(-time.Hour)
	if err := st.CreateKey(t.Context(), newTestKey(testKeyID, "h", now)); err != nil {
		t.Fatal(err)
	}
	const minute = time.Minute // insertChallenges adds it for the deadline
	insertChallenges(t, st, []seedChallenge{
		{"c_old", testKeyID, ChallengeApproved, since.Add(-minute - time.Second)},
		{"c_edge", testKeyID, ChallengeApproved, since.Add(-minute)},
		{"c_fraction", testKeyID, ChallengeDenied, since.Add(-minute + time.Millisecond)},
		{"c_open", testKeyID, ChallengePending, now},
	})
	for _, step := range []string{"before the cleanup", "after it"} {
		stats, err := st.ActivityStats(t.Context(), now, since)
		if err != nil {
			t.Fatal(err)
		}
		if got := stats.Total; got.Granted != 1 || got.Denied != 1 || got.Pending != 1 || got.Expired != 0 {
			t.Errorf("%s: %+v, want one granted, denied and pending", step, got)
		}
		removeExpired(t, st, now, since)
	}
	if n := countRows(t, st, "challenges"); n != 3 {
		t.Errorf("%d requests left, want 3", n)
	}
}

// TestRequestCountsUseTheExactCutoff has requests of two users in the second of
// the cutoff.
func TestRequestCountsUseTheExactCutoff(t *testing.T) {
	const first, second = "u_first", "u_second"
	st := openTest(t)
	now := time.Date(2026, 3, 1, 12, 0, 0, int(800*time.Millisecond), time.UTC)
	since := now.Add(-time.Hour)
	for _, user := range []string{first, second} {
		key := newTestKey("k_"+user, "h_"+user, now)
		key.UserID = &user
		if err := errors.Join(st.CreateUser(t.Context(), &User{ID: user, Username: user, CreatedAt: now}),
			st.CreateKey(t.Context(), key)); err != nil {
			t.Fatal(err)
		}
	}
	created := func(expires time.Time) time.Time { return expires.Add(-time.Minute) } // insertChallenges adds it
	exact, later := created(since), created(since.Add(100*time.Millisecond))
	insertChallenges(t, st, []seedChallenge{
		{"c_before", "k_" + first, ChallengeApproved, created(since.Add(-700 * time.Millisecond))},
		{"c_exact", "k_" + first, ChallengeDenied, exact},
		{"c_after", "k_" + second, ChallengeApproved, later},
	})
	text := func(granted, denied int, lastGranted, lastDenied *time.Time) string {
		return fmt.Sprintf("%d granted, %d denied, last %v and %v", granted, denied, lastGranted, lastDenied)
	}
	want := map[string]string{first: text(0, 1, nil, &exact), second: text(1, 0, &later, nil),
		"": text(1, 1, &later, &exact)}
	for _, cleaned := range []bool{false, true} {
		stats, err := st.ActivityStats(t.Context(), now, since)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for user, a := range stats.Users {
			got[user] = text(a.Granted, a.Denied, a.LastGranted, a.LastDenied)
		}
		all := stats.Total
		if got[""] = text(all.Granted, all.Denied, all.LastGranted, all.LastDenied); !maps.Equal(got, want) {
			t.Errorf("after a cleanup %t: %v, want %v", cleaned, got, want)
		}
		removeExpired(t, st, now, since)
	}
}

func TestInvitesAndFormRecordsAreRemoved(t *testing.T) {
	st := openTest(t)
	now := nowUTC()
	if err := st.CreateUser(t.Context(), &User{ID: auditOwner, Username: "u", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	used, err := st.CreateInvite(t.Context(), auditOwner, now.Add(-inviteTTL-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	old := now.Add(-inviteTTL)
	if _, err := st.ConsumeInvite(t.Context(), used, "h", old, old); err != nil {
		t.Fatal(err)
	}
	open, err := st.CreateInvite(t.Context(), auditOwner, now)
	if err != nil {
		t.Fatal(err)
	}
	created := now.Add(-formRecordTTL - time.Minute)
	kept := newTestKey("k_kept", "h1", created)
	if _, err := st.CreateKeyOnce(t.Context(), kept); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateInviteOnce(t.Context(), "i_new", auditOwner, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InviteUser(t.Context(), open, now); !errors.Is(err, ErrNotFound) {
		t.Fatal("a new invite must replace the open one")
	}
	if _, err := st.db.ExecContext(t.Context(), `INSERT INTO form_submissions VALUES ('k_removed', ?)`,
		FormatTime(created)); err != nil {
		t.Fatal(err)
	}
	removeExpired(t, st, now, now)
	if n := countRows(t, st, "invites"); n != 1 {
		t.Errorf("%d invites left, want the open one", n)
	}
	if n := countRows(t, st, "form_submissions"); n != 2 {
		t.Errorf("%d form records left, want the recent one and the one of a key that exists", n)
	}
	if isNew, err := st.CreateKeyOnce(t.Context(), kept); err != nil || isNew {
		t.Errorf("the old form of an existing key: new %v, %v", isNew, err)
	}
}
