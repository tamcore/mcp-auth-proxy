package gate

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// guess blocks a call and tries wrong codes until the gate stops checking them.
// It returns how many were checked, and the time at which the next can be.
func (e *testEnv) guess(t *testing.T) (checked int, next time.Time) {
	t.Helper()
	if _, err := e.gate.Block(t.Context(), e.key, tool("echo")); err != nil {
		t.Fatal(err)
	}
	for {
		_, err := e.gate.Verify(t.Context(), e.key, "wrong")
		if wait, ok := errors.AsType[*store.WaitError](err); ok {
			return checked, wait.Until
		}
		switch {
		case errors.Is(err, ErrWrongCode), errors.Is(err, ErrExhausted):
			checked++
		default:
			t.Fatal(err)
		}
	}
}

func TestWrongCodesAreLimitedOverAllRequests(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.db")
	e := newTestEnvAt(t, path)
	begin := e.now
	perDay := map[int]int{}
	for clock := begin; clock.Before(begin.Add(10 * 24 * time.Hour)); {
		e.gate.now = func() time.Time { return clock }
		checked, next := e.guess(t)
		perDay[int(clock.Sub(begin)/(24*time.Hour))] += checked
		if !next.After(clock) {
			t.Fatalf("the wait ends at %v, not after %v", next, clock)
		}
		clock = next
		restarted := *e // the count is in the database, not in the gate
		restarted.gate = New(Options{Store: e.st, Digits: 5, Expiry: 3 * time.Minute, MaxAttempts: 3,
			RenotifyFloor: 30 * time.Second, DefaultTTL: time.Hour, Notifier: e.ntf})
		e = &restarted
	}
	if perDay[0] > 36 {
		t.Errorf("%d wrong codes were checked on the first day", perDay[0])
	}
	for day := 1; day < 10; day++ {
		if perDay[day] > 3 {
			t.Errorf("%d wrong codes were checked on day %d", perDay[day], day+1)
		}
	}
	if e.ntf.count() > 25 {
		t.Errorf("the owner got %d notifications", e.ntf.count())
	}
}

func TestRightCodeAfterTheWaitResetsIt(t *testing.T) {
	e := newTestEnv(t)
	other := &store.Key{ID: "k_other", Kind: store.KeyKindStatic, Label: "other", SecretHash: "h2", CreatedAt: e.now}
	if err := e.st.CreateKey(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	if checked, _ := e.guess(t); checked != 3 {
		t.Fatalf("%d codes were checked", checked)
	}
	msg, err := e.gate.Block(t.Context(), e.key, tool("echo"))
	if err != nil || !strings.Contains(msg, "too many wrong one-time codes") || e.ntf.count() != 1 {
		t.Errorf("during the wait: %q, %d notifications, %v", msg, e.ntf.count(), err)
	}
	if _, err := e.gate.Block(t.Context(), other, tool("echo")); err != nil || e.ntf.count() != 2 {
		t.Errorf("another key waits too: %v", err)
	}
	e.advance(firstWait)
	if _, err := e.gate.Block(t.Context(), e.key, tool("echo")); err != nil || e.ntf.count() != 3 {
		t.Fatalf("after the wait: %d notifications, %v", e.ntf.count(), err)
	}
	if _, err := e.gate.Verify(t.Context(), e.key, e.ntf.last().PendingOTP); err != nil {
		t.Fatalf("the right code after the wait: %v", err)
	}
	if err := e.st.EndSessions(t.Context(), e.key.ID, e.gate.now()); err != nil {
		t.Fatal(err)
	}
	if _, next := e.guess(t); next.Sub(e.gate.now()) != firstWait {
		t.Errorf("the next wait is %v, want %v again", next.Sub(e.gate.now()), firstWait)
	}
}

func TestOwnerCanAuthorizeDuringTheWait(t *testing.T) {
	e := newTestEnv(t)
	e.guess(t)
	if _, err := e.gate.Authorize(t.Context(), e.key, store.AllServers(), time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	key, err := e.st.KeyByID(t.Context(), e.key.ID)
	if err != nil || key.CodeWaitUntil != nil || !covered(e.gate, e.key.ID) {
		t.Errorf("the key still waits: %+v, %v", key, err)
	}
}

func TestClosedRequestIsNotReplacedWithinTheFloor(t *testing.T) {
	e := newTestEnv(t)
	ch := e.block(t)
	if err := e.gate.Deny(t.Context(), ch.ID, e.gate.sig(ch.ID)); err != nil {
		t.Fatal(err)
	}
	e.advance(29 * time.Second)
	msg, err := e.gate.Block(t.Context(), e.key, tool("echo"))
	if err != nil || !strings.Contains(msg, "denied or used up") || e.ntf.count() != 1 {
		t.Errorf("soon after a denial: %q, %d notifications, %v", msg, e.ntf.count(), err)
	}
	e.advance(30 * time.Second)
	if _, err := e.gate.Block(t.Context(), e.key, tool("echo")); err != nil || e.ntf.count() != 2 {
		t.Errorf("after the floor: %d notifications, %v", e.ntf.count(), err)
	}
}

// TestFloorSurvivesTheRemovalOfTheRequest has a floor that is longer than the
// time for which requests are kept, and a restart of the proxy.
func TestFloorSurvivesTheRemovalOfTheRequest(t *testing.T) {
	const floor = 10 * time.Minute
	for name, closeRequest := range map[string]func(t *testing.T, e *testEnv){
		"denied": func(t *testing.T, e *testEnv) {
			ch := e.block(t)
			if err := e.gate.Deny(t.Context(), ch.ID, e.gate.sig(ch.ID)); err != nil {
				t.Fatal(err)
			}
		},
		"used up": func(t *testing.T, e *testEnv) { e.guess(t) },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "proxy.db")
			e := newTestEnvAt(t, path)
			begin := e.gate.now()
			start := func(at time.Time) { // a new proxy on the same database
				st, err := store.Open(t.Context(), path)
				if err := errors.Join(err, e.st.Close()); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = st.Close() })
				e.st = st
				e.gate = New(Options{Store: e.st, Digits: 5, Expiry: 3 * time.Minute, MaxAttempts: 3, RenotifyFloor: floor,
					DefaultTTL: time.Hour, Notifier: e.ntf, SignSecret: []byte("secret"), Now: func() time.Time { return at }})
			}
			start(begin)
			closeRequest(t, e)
			if _, err := e.st.DB().ExecContext(t.Context(), `DELETE FROM challenges`); err != nil {
				t.Fatal(err)
			}
			other := &store.Key{ID: "k_free", Kind: store.KeyKindStatic, Label: "o", SecretHash: "h_free", CreatedAt: begin}
			if err := e.st.CreateKey(t.Context(), other); err != nil {
				t.Fatal(err)
			}
			start(begin.Add(floor - time.Second))
			msg, err := e.gate.Block(t.Context(), e.key, tool("echo"))
			if err != nil || !strings.Contains(msg, "denied or used up") || e.ntf.count() != 1 {
				t.Errorf("within the floor: %q, %d notifications, %v", msg, e.ntf.count(), err)
			}
			if _, err := e.gate.Block(t.Context(), other, tool("echo")); err != nil || e.ntf.count() != 2 {
				t.Errorf("another key: %d notifications, %v", e.ntf.count(), err)
			}
			start(begin.Add(floor))
			for range 2 { // the second call shares the request
				if _, err := e.gate.Block(t.Context(), e.key, tool("echo")); err != nil || e.ntf.count() != 3 {
					t.Errorf("after the floor: %d notifications, %v", e.ntf.count(), err)
				}
			}
		})
	}
}

func TestVerifyNamesTheWaitWithoutAnOpenRequest(t *testing.T) {
	e := newTestEnv(t)
	_, until := e.guess(t) // uses up the only request
	wait, ok := errors.AsType[*store.WaitError](verifyError(t, e))
	if !ok || !wait.WrongCodes || !wait.Until.Equal(until) {
		t.Errorf("during the wait: %+v", wait)
	}
	e.advance(firstWait)
	if err := verifyError(t, e); !errors.Is(err, ErrNoChallenge) {
		t.Errorf("after the wait: %v", err)
	}
}

func verifyError(t *testing.T, e *testEnv) error {
	t.Helper()
	_, err := e.gate.Verify(t.Context(), e.key, "12345")
	return err
}

func TestWaitGrowsToItsLimit(t *testing.T) {
	g := newTestEnv(t).gate
	for failures, want := range map[int]time.Duration{1: 0, 2: 0, 3: time.Minute, 4: 0, 6: 2 * time.Minute,
		9: 4 * time.Minute, 33: 1024 * time.Minute, 36: maxWait, 3_000_000: maxWait} {
		if got := g.codeWait(failures); got != want {
			t.Errorf("after %d wrong codes: %v, want %v", failures, got, want)
		}
	}
}
