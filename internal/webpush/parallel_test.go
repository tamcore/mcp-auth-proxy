package webpush

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const firstUser, secondUser = "u_1", "u_2"

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func answer(status int) (*http.Response, error) {
	return &http.Response{StatusCode: status, Body: http.NoBody, Header: http.Header{}}, nil
}

func senderWith(t *testing.T, devices int, rt roundTripper) (*Sender, *store.Store) {
	t.Helper()
	st := openStore(t)
	for i := range devices {
		sub := newDevice(t).subscription(fmt.Sprintf("https://push.example/secret-path-%02d", i))
		sub.ID = fmt.Sprintf("ps_%02d", i)
		if err := st.SavePushSubscription(t.Context(), sub); err != nil {
			t.Fatal(err)
		}
	}
	keys, err := EnsureKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return New(st, &http.Client{Transport: rt}, keys, "https://proxy.example", nil), st
}

func TestSlowDeviceDoesNotHoldUpTheOthers(t *testing.T) {
	fast := make(chan struct{})
	s, st := senderWith(t, 3, func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(r.URL.Path, "00"): // the first device never answers
			select {
			case <-fast:
			case <-time.After(10 * time.Second):
				return nil, errors.New("the second device was never contacted")
			}
			<-r.Context().Done()
			return nil, r.Context().Err()
		case strings.HasSuffix(r.URL.Path, "01"):
			close(fast)
			return answer(http.StatusCreated)
		}
		return answer(http.StatusGone)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	sent, err := s.Push(ctx, firstUser, Payload{Body: "x"})
	if sent != (Report{Sent: 1, Failed: 2}) || !errors.Is(err, context.DeadlineExceeded) ||
		!strings.Contains(err.Error(), "ps_00") {
		t.Fatalf("delivered %+v, %v; want 1, 2 failed and a deadline error for the slow device", sent, err)
	}
	if strings.Contains(err.Error(), "push.example") || strings.Contains(err.Error(), "secret-path") {
		t.Fatalf("the error names the device's endpoint: %v", err)
	}
	s.Wait()
	subs, err := st.ListPushSubscriptions(t.Context(), firstUser)
	if err != nil || len(subs) != 2 {
		t.Fatalf("a gone device must be removed after the deadline too: %d left, %v", len(subs), err)
	}
}

func TestParallelSendsAreBounded(t *testing.T) {
	const devices = 3 * maxParallelSends
	var mu sync.Mutex
	running, most := 0, 0
	s, st := senderWith(t, devices, func(*http.Request) (*http.Response, error) {
		mu.Lock()
		running++
		most = max(most, running)
		mu.Unlock()
		time.Sleep(time.Second)
		mu.Lock()
		running--
		mu.Unlock()
		return answer(http.StatusCreated)
	})
	subs, err := st.ListPushSubscriptions(t.Context(), firstUser)
	if err != nil || len(subs) != devices {
		t.Fatalf("subscriptions: %d, %v", len(subs), err)
	}
	synctest.Test(t, func(t *testing.T) {
		results := deliver(len(subs), func(i int) error { return s.Send(t.Context(), subs[i], Payload{}) })
		if err := errors.Join(results...); err != nil {
			t.Fatal(err)
		}
	})
	if most != maxParallelSends {
		t.Fatalf("%d sends ran at once, want %d", most, maxParallelSends)
	}
}

func TestLateCleanupKeepsANewRegistration(t *testing.T) {
	for name, tc := range map[string]struct {
		newOwner string // who registers the gone endpoint again, "" for nobody
		left     int    // registrations of the gone endpoint afterwards
	}{
		"registered again by the same user": {firstUser, 1},
		"registered by another user":        {secondUser, 1},
		"not registered again":              {"", 0},
	} {
		t.Run(name, func(t *testing.T) {
			owners := ownersAfterLateCleanup(t, tc.newOwner)
			if len(owners) != tc.left {
				t.Errorf("%d registrations of the gone endpoint are left, want %d", len(owners), tc.left)
			}
			for _, owner := range owners {
				if owner != tc.newOwner {
					t.Errorf("%s has the endpoint, want %s", owner, tc.newOwner)
				}
			}
		})
	}
}

// ownersAfterLateCleanup pushes to a gone and a slow device. Before the slow
// one answers, newOwner registers the gone endpoint again. It returns who has
// that endpoint after the cleanup.
func ownersAfterLateCleanup(t *testing.T, newOwner string) []string {
	t.Helper()
	held, release := make(chan struct{}), make(chan struct{})
	s, st := senderWith(t, 2, func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "00") {
			return answer(http.StatusGone)
		}
		close(held)
		<-release
		return answer(http.StatusCreated)
	})
	other := &store.User{ID: secondUser, Username: "u2", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	subs, err := st.ListPushSubscriptions(t.Context(), firstUser)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan Report, 1)
	go func() {
		sent, _ := s.Push(t.Context(), firstUser, Payload{})
		done <- sent
	}()
	<-held
	if newOwner != "" { // the same endpoint and keys, as a browser reuses them
		again := *subs[0]
		again.ID, again.UserID = newRegistration, newOwner
		if err := st.SavePushSubscription(t.Context(), &again); err != nil {
			t.Fatal(err)
		}
	}
	close(release)
	if sent := <-done; sent != (Report{Sent: 1, Failed: 1}) {
		t.Fatalf("delivered %+v, want 1 and 1 failed", sent)
	}
	s.Wait()
	return ownersOfGoneEndpoint(t, st)
}

const newRegistration = "ps_again"

func ownersOfGoneEndpoint(t *testing.T, st *store.Store) []string {
	t.Helper()
	var owners []string
	for _, user := range []string{firstUser, secondUser} {
		subs, err := st.ListPushSubscriptions(t.Context(), user)
		if err != nil {
			t.Fatal(err)
		}
		for _, sub := range subs {
			if !strings.HasSuffix(sub.Endpoint, "00") {
				continue
			}
			if sub.ID != newRegistration {
				t.Errorf("%s still has the gone registration %s", user, sub.ID)
			}
			owners = append(owners, user)
		}
	}
	return owners
}

// TestBlockedStoreDoesNotDelayPush holds the only database connection while
// several devices turn out to be gone.
func TestBlockedStoreDoesNotDelayPush(t *testing.T) {
	const devices = 6
	var st *store.Store // set before the first request
	var once sync.Once
	release := func() {}
	var s *Sender
	s, st = senderWith(t, devices, func(r *http.Request) (*http.Response, error) {
		once.Do(func() {
			conn, err := st.DB().Conn(context.Background())
			if err != nil {
				t.Error(err)
				return
			}
			release = func() { _ = conn.Close() }
		})
		if strings.HasSuffix(r.URL.Path, "00") {
			return answer(http.StatusCreated)
		}
		return answer(http.StatusGone)
	})
	start := time.Now()
	sent, err := s.Push(t.Context(), firstUser, Payload{})
	if took := time.Since(start); sent != (Report{Sent: 1, Failed: devices - 1}) || err != nil || took > forgetTimeout/2 {
		t.Errorf("delivered %+v after %v, %v; Push must not wait for the store", sent, took, err)
	}
	release()
	s.Wait()
	subs, err := st.ListPushSubscriptions(t.Context(), firstUser)
	if err != nil || len(subs) != 1 {
		t.Errorf("%d subscriptions are left, want 1, %v", len(subs), err)
	}
}

func TestCleanupIsBoundedForAllDevicesTogether(t *testing.T) {
	const devices = 5
	s, st := senderWith(t, devices, func(*http.Request) (*http.Response, error) { return answer(http.StatusGone) })
	subs, err := st.ListPushSubscriptions(t.Context(), firstUser)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := st.DB().Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	start := time.Now()
	s.forget(t.Context(), firstUser, subs)
	if took := time.Since(start); took > forgetTimeout+time.Second {
		t.Errorf("the cleanup of %d devices took %v, want at most %v", devices, took, forgetTimeout)
	}
}
