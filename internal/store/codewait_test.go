package store

import (
	"errors"
	"testing"
	"time"
)

func TestRightCodeWaitsToo(t *testing.T) {
	st, now := openTest(t), nowUTC()
	key := newTestKey(testKeyID, "h", now)
	if err := st.CreateKey(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	ch := newTestChallenge("c1", "h", "t", now, now.Add(time.Hour))
	if err := st.CreateChallenge(t.Context(), ch); err != nil {
		t.Fatal(err)
	}
	wait := func(int) time.Duration { return time.Minute }
	if n, err := st.ReserveAttempt(t.Context(), ch, 3, now, wait); err != nil || n != 1 {
		t.Fatalf("%d attempts, %v", n, err)
	}
	grant := func(at time.Time) error {
		sess := &Session{KeyID: key.ID, Scope: AllServers(),
			CreatedAt: at, ExpiresAt: at.Add(time.Hour), Origin: OriginOTP}
		return st.GrantSession(t.Context(), sess, Grant{ChallengeID: ch.ID, MaxAttempts: 3})
	}
	until, isWait := errors.AsType[*WaitError](grant(now.Add(30 * time.Second)))
	if !isWait || !until.Until.Equal(now.Add(time.Minute)) {
		t.Errorf("a right code during the wait: %+v", until)
	}
	if _, err := st.SessionFor(t.Context(), key.ID, Scope{}, now); !errors.Is(err, ErrNotFound) {
		t.Errorf("the key has a session: %v", err)
	}
	got, err := st.ChallengeByID(t.Context(), ch.ID)
	if err != nil || got.Attempts != 1 || got.Status != ChallengePending {
		t.Errorf("the refused code changed the request: %+v, %v", got, err)
	}
	if err := grant(now.Add(time.Minute)); err != nil {
		t.Errorf("the same code after the wait: %v", err)
	}
}
