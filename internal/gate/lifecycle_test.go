package gate

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func (e *testEnv) block(t *testing.T) *store.Challenge {
	t.Helper()
	if _, err := e.gate.Block(t.Context(), e.key, tool("t")); err != nil {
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
			_, err := e.gate.Authorize(t.Context(), e.key, store.AllServers(), time.Time{}, false)
			return err
		}, true},
		"shorter one-off": {func(t *testing.T, e *testEnv) error {
			t.Helper()
			_, err := e.gate.Authorize(t.Context(), e.key, store.AllServers(), e.now.Add(time.Minute), false)
			return err
		}, true},
		"end session": {func(t *testing.T, e *testEnv) error {
			t.Helper()
			return e.st.EndSessions(t.Context(), e.key.ID, e.now)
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
			if _, err := e.gate.Approve(t.Context(), old.ID, sig); !errors.Is(err, ErrSuperseded) {
				t.Errorf("approve: %v", err)
			}
			if err := e.gate.Deny(t.Context(), old.ID, sig); !errors.Is(err, ErrSuperseded) {
				t.Errorf("deny: %v", err)
			}
			if _, err := e.gate.Verify(t.Context(), e.key, old.PendingOTP); !errors.Is(err, ErrNoChallenge) {
				t.Errorf("code: %v", err)
			}
			if got := covered(e.gate, e.key.ID); got != tc.authorized {
				t.Fatalf("authorized = %v, want %v", got, tc.authorized)
			}
			if err := e.st.EndSessions(t.Context(), e.key.ID, e.now); err != nil {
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
	if _, err := e.gate.Authorize(t.Context(), e.key, store.AllServers(), time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	fresh := New(Options{Store: e.st, Digits: 5, Expiry: 3 * time.Minute, MaxAttempts: 3, DefaultTTL: time.Hour,
		SignSecret: e.gate.secret, Now: func() time.Time { return e.now }})
	if _, err := fresh.Approve(t.Context(), old.ID, fresh.sig(old.ID)); !errors.Is(err, ErrSuperseded) {
		t.Fatalf("approve after a restart: %v", err)
	}
	if !covered(fresh, e.key.ID) {
		t.Fatal("the session is gone after a restart")
	}
}

func TestBlockReportsAnAuthorizationThatWonTheRace(t *testing.T) {
	e := newTestEnv(t)
	if _, err := e.gate.Authorize(t.Context(), e.key, store.AllServers(), time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.gate.Block(t.Context(), e.key, tool("t")); !errors.Is(err, ErrAuthorized) {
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
			func() { _, _ = e.gate.Authorize(t.Context(), e.key, store.AllServers(), time.Time{}, false) },
			func() { _, _ = e.gate.Approve(t.Context(), ch.ID, sig) },
			func() { _ = e.gate.Deny(t.Context(), ch.ID, sig) },
			func() { _, _ = e.gate.Verify(t.Context(), e.key, ch.PendingOTP) },
			func() { _ = e.st.EndSessions(t.Context(), e.key.ID, e.now) },
			func() { _, _ = e.gate.Block(t.Context(), e.key, tool("t")) },
		} {
			wg.Go(action)
		}
		wg.Wait()
		_, err := e.st.PendingChallenge(t.Context(), e.key.ID, e.now)
		if err == nil && covered(e.gate, e.key.ID) {
			t.Fatal("the key is authorized and still has a pending request")
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
	}
}

// TestRevokedKeyKeepsNoOpenRequest runs a blocked call, which holds the key
// from before the revocation, and the revocation in both orders.
func TestRevokedKeyKeepsNoOpenRequest(t *testing.T) {
	for name, revokeFirst := range map[string]bool{"revocation first": true, "request first": false} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "proxy.db")
			e := newTestEnvAt(t, path)
			other := e.newOwnedKey(t, time.Hour)
			if _, err := e.gate.Block(t.Context(), other, tool("t")); err != nil {
				t.Fatal(err)
			}
			pushes := e.ntf.count()
			revoke := func() {
				if err := e.st.RevokeKey(t.Context(), e.key.ID, e.now); err != nil {
					t.Fatal(err)
				}
			}
			if revokeFirst {
				revoke()
				if _, err := e.gate.Block(t.Context(), e.key, tool("t")); !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("want ErrNotFound for a revoked key, got %v", err)
				}
				if e.ntf.count() != pushes || len(e.gate.codes) != 1 {
					t.Fatal("a revoked key caused a notification or a stored code")
				}
			} else {
				e.block(t)
				revoke()
			}
			if err := e.st.Close(); err != nil {
				t.Fatal(err)
			}
			st, err := store.Open(t.Context(), path) // restart
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			if _, err := st.PendingChallengeAny(t.Context(), e.key.ID); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("the revoked key has an open request: %v", err)
			}
			stats, err := st.ActivityStats(t.Context(), e.now, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			if stats.Total.Pending != 1 || stats.Users[ownerID].Pending != 1 {
				t.Errorf("want only the other key's open request, got %+v", stats.Total)
			}
		})
	}
}
