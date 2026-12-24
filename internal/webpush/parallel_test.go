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
	sent, err := s.Push(ctx, "u_1", Payload{Body: "x"})
	if sent != 1 || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "ps_00") {
		t.Fatalf("delivered %d, %v; want 1 and a deadline error for the slow device", sent, err)
	}
	if strings.Contains(err.Error(), "push.example") || strings.Contains(err.Error(), "secret-path") {
		t.Fatalf("the error names the device's endpoint: %v", err)
	}
	subs, err := st.ListPushSubscriptions(t.Context(), "u_1")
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
	subs, err := st.ListPushSubscriptions(t.Context(), "u_1")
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
