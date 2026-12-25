package gate

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const parallel = 40

func TestConcurrentWrongGuessesAreCheckedAtMostMaxAttemptsTimes(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	if _, err := e.gate.Block(ctx, e.key, tool("echo")); err != nil {
		t.Fatal(err)
	}
	wrong := "00000"
	if wrong == e.ntf.last().PendingOTP {
		wrong = "11111"
	}
	var wrongCode atomic.Int32
	var wg sync.WaitGroup
	for range parallel {
		wg.Go(func() {
			if _, err := e.gate.Verify(ctx, e.key, wrong); errors.Is(err, ErrWrongCode) {
				wrongCode.Add(1)
			}
		})
	}
	wg.Wait()
	if n := wrongCode.Load(); n > 2 {
		t.Fatalf("%d parallel guesses were answered as wrong codes; at most MaxAttempts-1 (2) may be", n)
	}
	ch, err := e.st.ChallengeByID(ctx, e.ntf.last().ID)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Attempts != 3 {
		t.Fatalf("attempts %d, want 3", ch.Attempts)
	}
}

func TestConcurrentApproveAndDenyResolveOnce(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	if _, err := e.gate.Block(ctx, e.key, tool("echo")); err != nil {
		t.Fatal(err)
	}
	id := e.ntf.last().ID
	sig := e.gate.sig(id)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for i := range parallel {
		wg.Go(func() {
			resolve := func(ctx context.Context, id, sig string) error {
				_, err := e.gate.Approve(ctx, id, sig)
				return err
			}
			if i%2 == 1 {
				resolve = e.gate.Deny
			}
			if resolve(ctx, id, sig) == nil {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if n := ok.Load(); n != 1 {
		t.Fatalf("%d approve/deny calls succeeded on one challenge, want exactly 1", n)
	}
}

func TestVerifyReportsADatabaseErrorAsSuch(t *testing.T) {
	e := newTestEnv(t)
	_ = e.st.Close()
	if _, err := e.gate.Verify(context.Background(), e.key, "12345"); err == nil || errors.Is(err, ErrNoChallenge) {
		t.Fatalf("a database failure must not read as 'no challenge': %v", err)
	}
}

func TestParallelBlockedCallsShareOneRequest(t *testing.T) {
	e := newTestEnv(t)
	for round := range 5 {
		messages := make([]string, parallel)
		var wg sync.WaitGroup
		for i := range parallel {
			wg.Go(func() {
				msg, err := e.gate.Block(t.Context(), e.key, tool("echo"))
				if err != nil {
					t.Error(err)
				}
				messages[i] = msg
			})
		}
		wg.Wait()
		if n := e.ntf.count(); n != round+1 {
			t.Fatalf("%d notifications after round %d, want one per round", n, round+1)
		}
		last := e.ntf.last()
		ch, err := e.st.PendingChallenge(t.Context(), e.key.ID, e.gate.now())
		if err != nil || ch.ID != last.ID {
			t.Fatalf("the request of the notification is not the open one: %v", err)
		}
		for _, msg := range messages {
			if !strings.Contains(msg, last.ExpiresAt.Format(time.RFC3339)) {
				t.Fatalf("a call names another expiry: %q", msg)
			}
		}
		e.advance(time.Duration(round+1) * time.Minute) // past the re-notify floor
	}
}
