package store

import (
	"errors"
	"testing"
	"time"
)

const (
	offUser  = "u_off"
	stayUser = "u_stay"
	liveKey  = "k_live"
	openKey  = "k_open"
	stayKey  = "k_stay"
	stayOpen = "k_stay_open"
	openAsk  = "c_open"
	stayAsk  = "c_stay"
	lateAsk  = "c_late"
)

// seedDisable creates two users, each with a key that has a session and a key
// with a pending challenge.
func seedDisable(t *testing.T, now time.Time) *Store {
	t.Helper()
	st := openTest(t)
	for user, keys := range map[string][3]string{
		offUser: {liveKey, openKey, openAsk}, stayUser: {stayKey, stayOpen, stayAsk},
	} {
		if err := st.CreateUser(t.Context(), &User{ID: user, Username: user, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		for _, id := range keys[:2] {
			key := newTestKey(id, "h_"+id, now)
			key.UserID = &user
			if err := st.CreateKey(t.Context(), key); err != nil {
				t.Fatal(err)
			}
		}
		grantTestSession(t, st, keys[0], now)
		ask(t, st, keys[2], keys[1], now)
	}
	return st
}

func grantTestSession(t *testing.T, st *Store, keyID string, now time.Time) {
	t.Helper()
	sess := &Session{KeyID: keyID, Scope: AllServers(),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: OriginApprove}
	if err := st.GrantSession(t.Context(), sess, Grant{}); err != nil {
		t.Fatal(err)
	}
}

func ask(t *testing.T, st *Store, id, keyID string, now time.Time) {
	t.Helper()
	ch := newTestChallenge(id, "h", "t", now, now.Add(time.Minute))
	ch.KeyID = keyID
	if err := st.CreateChallenge(t.Context(), ch); err != nil {
		t.Fatal(err)
	}
}

func hasSession(t *testing.T, st *Store, keyID string, now time.Time) bool {
	t.Helper()
	_, err := st.SessionFor(t.Context(), keyID, Scope{}, now)
	if err != nil && !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

func setDisabled(t *testing.T, st *Store, disabled bool, now time.Time) {
	t.Helper()
	if err := st.SetUserDisabled(t.Context(), offUser, disabled, now); err != nil {
		t.Fatal(err)
	}
}

func TestDisableEndsTheSessionsOfThatUserOnly(t *testing.T) {
	now := nowUTC()
	st := seedDisable(t, now)
	setDisabled(t, st, true, now)
	setDisabled(t, st, false, now)

	if hasSession(t, st, liveKey, now) {
		t.Error("the key session works again after the user was enabled")
	}
	if got := statusOfChallenge(t, st, openAsk); got != ChallengeSuperseded {
		t.Errorf("the open request is %q, want %q", got, ChallengeSuperseded)
	}
	off, err := st.UserByID(t.Context(), offUser)
	if err != nil {
		t.Fatal(err)
	}
	if off.Disabled || off.SessionsSince == nil || !off.SessionsSince.After(now) {
		t.Errorf("web logins from before are not ended: %+v", off)
	}
	stay, err := st.UserByID(t.Context(), stayUser)
	if err != nil {
		t.Fatal(err)
	}
	if !hasSession(t, st, stayKey, now) || statusOfChallenge(t, st, stayAsk) != ChallengePending ||
		stay.SessionsSince != nil {
		t.Errorf("another user was affected: %+v", stay)
	}
}

func TestEnableEndsWhatWasGrantedWhileDisabled(t *testing.T) {
	now := nowUTC()
	st := seedDisable(t, now)
	setDisabled(t, st, true, now)
	grantTestSession(t, st, liveKey, now) // a request that was under way
	ask(t, st, lateAsk, openKey, now)
	setDisabled(t, st, false, now)
	if hasSession(t, st, liveKey, now) || statusOfChallenge(t, st, lateAsk) == ChallengePending {
		t.Fatal("an authorization from the disabled time is still usable")
	}
}

func TestDisableKeepsAnExpiredRequestExpired(t *testing.T) {
	now := nowUTC()
	st := seedDisable(t, now)
	setDisabled(t, st, true, now.Add(time.Minute))
	if got := statusOfChallenge(t, st, openAsk); got != ChallengeExhausted {
		t.Fatalf("the expired request is %q, want %q", got, ChallengeExhausted)
	}
}

func TestEnableOfAnEnabledUserEndsNothing(t *testing.T) {
	now := nowUTC()
	st := seedDisable(t, now)
	setDisabled(t, st, false, now)
	u, err := st.UserByID(t.Context(), offUser)
	if err != nil {
		t.Fatal(err)
	}
	if !hasSession(t, st, liveKey, now) || u.SessionsSince != nil {
		t.Fatal("a repeated Enable ended sessions")
	}
}

func TestDisableIsAtomic(t *testing.T) {
	now := nowUTC()
	st := seedDisable(t, now)
	if _, err := st.DB().Exec(`CREATE TRIGGER fail_end BEFORE DELETE ON sessions
BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserDisabled(t.Context(), offUser, true, now); err == nil {
		t.Fatal("a failure to end the sessions was not reported")
	}
	u, err := st.UserByID(t.Context(), offUser)
	if err != nil {
		t.Fatal(err)
	}
	if u.Disabled || u.SessionsSince != nil {
		t.Fatalf("half of the change was stored: %+v", u)
	}
}
