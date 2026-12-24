package gate

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func (e *testEnv) block(t *testing.T) *store.Challenge {
	t.Helper()
	if _, err := e.gate.Block(t.Context(), e.key, "t"); err != nil {
		t.Fatal(err)
	}
	return e.ntf.last()
}

func (e *testEnv) status(t *testing.T, id string) string {
	t.Helper()
	ch, err := e.st.ChallengeByID(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return ch.Status
}

func TestSupersededRequestIsTerminal(t *testing.T) {
	for name, tc := range map[string]struct {
		change     func(*testing.T, *testEnv) error
		authorized bool
	}{
		"authorize": {func(t *testing.T, e *testEnv) error {
			t.Helper()
			_, err := e.gate.Authorize(t.Context(), e.key, time.Time{})
			return err
		}, true},
		"shorter one-off": {func(t *testing.T, e *testEnv) error {
			t.Helper()
			_, err := e.gate.Authorize(t.Context(), e.key, e.now.Add(time.Minute))
			return err
		}, true},
		"end session": {func(t *testing.T, e *testEnv) error {
			t.Helper()
			return e.st.EndSession(t.Context(), e.key.ID, e.now)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			old := e.block(t)
			if err := tc.change(t, e); err != nil {
				t.Fatal(err)
			}
			if got := e.status(t, old.ID); got != store.ChallengeSuperseded {
				t.Fatalf("status %q, want superseded", got)
			}
			sig := e.gate.sig(old.ID)
			if err := e.gate.Approve(t.Context(), old.ID, sig); !errors.Is(err, ErrSuperseded) {
				t.Errorf("approve: %v", err)
			}
			if err := e.gate.Deny(t.Context(), old.ID, sig); !errors.Is(err, ErrSuperseded) {
				t.Errorf("deny: %v", err)
			}
			if _, err := e.gate.Verify(t.Context(), e.key, old.PendingOTP); !errors.Is(err, ErrNoChallenge) {
				t.Errorf("code: %v", err)
			}
			if got := e.gate.Check(t.Context(), e.key.ID); got != tc.authorized {
				t.Fatalf("authorized = %v, want %v", got, tc.authorized)
			}
			if err := e.st.EndSession(t.Context(), e.key.ID, e.now); err != nil {
				t.Fatal(err)
			}
			if next := e.block(t); next.ID == old.ID || e.status(t, next.ID) != store.ChallengePending {
				t.Fatalf("the next blocked call must get its own request, got %+v", next)
			}
		})
	}
}

func TestSupersededStateSurvivesARestart(t *testing.T) {
	e := newTestEnv(t)
	old := e.block(t)
	if _, err := e.gate.Authorize(t.Context(), e.key, time.Time{}); err != nil {
		t.Fatal(err)
	}
	fresh := New(Options{Store: e.st, Digits: 5, Expiry: 3 * time.Minute, MaxAttempts: 3, DefaultTTL: time.Hour,
		SignSecret: e.gate.secret, Now: func() time.Time { return e.now }})
	if err := fresh.Approve(t.Context(), old.ID, fresh.sig(old.ID)); !errors.Is(err, ErrSuperseded) {
		t.Fatalf("approve after a restart: %v", err)
	}
	if !fresh.Check(t.Context(), e.key.ID) {
		t.Fatal("the session is gone after a restart")
	}
}

func TestBlockReportsAnAuthorizationThatWonTheRace(t *testing.T) {
	e := newTestEnv(t)
	if _, err := e.gate.Authorize(t.Context(), e.key, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.gate.Block(t.Context(), e.key, "t"); !errors.Is(err, ErrAuthorized) {
		t.Fatalf("want ErrAuthorized, got %v", err)
	}
	if e.ntf.count() != 0 {
		t.Fatal("an authorized key must not cause a push")
	}
}

func TestConcurrentTransitionsLeaveOneOutcome(t *testing.T) {
	for range 20 {
		e := newTestEnv(t)
		ch := e.block(t)
		sig := e.gate.sig(ch.ID)
		var wg sync.WaitGroup
		for _, action := range []func(){
			func() { _, _ = e.gate.Authorize(t.Context(), e.key, time.Time{}) },
			func() { _ = e.gate.Approve(t.Context(), ch.ID, sig) },
			func() { _ = e.gate.Deny(t.Context(), ch.ID, sig) },
			func() { _, _ = e.gate.Verify(t.Context(), e.key, ch.PendingOTP) },
			func() { _ = e.st.EndSession(t.Context(), e.key.ID, e.now) },
			func() { _, _ = e.gate.Block(t.Context(), e.key, "t") },
		} {
			wg.Go(action)
		}
		wg.Wait()
		_, err := e.st.PendingChallenge(t.Context(), e.key.ID, e.now)
		if err == nil && e.gate.Check(t.Context(), e.key.ID) {
			t.Fatal("the key is authorized and still has a pending request")
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
	}
}
