package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const oldAccess, newAccess, oldRefresh = "access-old", "access-new", "refresh-old"

// newRefresher has a stored token, and answer serves the token endpoint.
func newRefresher(t *testing.T, answer http.HandlerFunc) *authRoundTripper {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // else the server does not notice a closed connection
		answer(w, r)
	}))
	t.Cleanup(ts.Close)
	tok := &store.UpstreamToken{Upstream: "rotating", AccessToken: oldAccess, RefreshToken: oldRefresh}
	if err := st.SaveUpstreamToken(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	cfg := config.UpstreamConfig{Name: tok.Upstream, URL: "http://mcp.invalid", OAuth: &config.UpstreamOAuthConfig{
		AuthorizeURL: unusedAuthorize, TokenURL: ts.URL, ClientID: testClientID}}
	return &authRoundTripper{up: &Upstream{cfg: cfg, store: st, httpc: ts.Client()}}
}

func (rt *authRoundTripper) stored(t *testing.T) *store.UpstreamToken {
	t.Helper()
	tok, err := rt.up.store.GetUpstreamToken(t.Context(), rt.up.cfg.Name, "")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func sendNewToken(w http.ResponseWriter) {
	_, _ = io.WriteString(w, `{"access_token":"`+newAccess+`","refresh_token":"refresh-new"}`)
}

func TestRefreshEndsAlsoWithoutItsRequest(t *testing.T) {
	received, release := make(chan struct{}), make(chan struct{})
	var exchanges atomic.Int32
	rt := newRefresher(t, func(w http.ResponseWriter, _ *http.Request) {
		if exchanges.Add(1) == 1 {
			close(received)
		}
		<-release
		sendNewToken(w)
	})
	old := rt.stored(t)
	ctx, cancel := context.WithCancel(t.Context())
	first := make(chan error, 1)
	go func() { first <- rt.refresh(ctx, old) }()
	<-received
	second := make(chan error, 1)
	go func() { second <- rt.refresh(t.Context(), old) }()
	cancel()
	select {
	case err := <-first:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("the cancelled request got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the cancelled request waits for the token endpoint")
	}
	close(release)
	if err := <-second; err != nil {
		t.Errorf("the next request: %v", err)
	}
	if got := rt.stored(t).AccessToken; got != newAccess || exchanges.Load() != 1 {
		t.Errorf("stored the new token: %t, after %d exchanges, want one", got == newAccess, exchanges.Load())
	}
}

func TestRefreshWithoutAnAnswerIsBounded(t *testing.T) {
	var stalls atomic.Bool
	stalls.Store(true)
	rt := newRefresher(t, func(w http.ResponseWriter, r *http.Request) {
		if stalls.Load() {
			<-r.Context().Done()
			return
		}
		sendNewToken(w)
	})
	rt.up.refreshTimeout = 50 * time.Millisecond
	if err := rt.refresh(t.Context(), rt.stored(t)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want the limit of the refresh, got %v", err)
	}
	stalls.Store(false)
	rt.up.refreshTimeout = 0
	if err := rt.refresh(t.Context(), rt.stored(t)); err != nil || rt.stored(t).AccessToken != newAccess {
		t.Errorf("the next refresh failed: %v", err)
	}
}

func TestQueuedRefreshOfAGoneRequestSendsNothing(t *testing.T) {
	var exchanges atomic.Int32
	rt := newRefresher(t, func(w http.ResponseWriter, _ *http.Request) {
		exchanges.Add(1)
		sendNewToken(w)
	})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := rt.rotate(ctx, rt.stored(t)); !errors.Is(err, context.Canceled) || exchanges.Load() != 0 {
		t.Errorf("%d exchanges, %v", exchanges.Load(), err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestRequestsThatFailTogetherShareOneRefresh has two requests that were both
// refused with the same token set. The server may keep the access token.
func TestRequestsThatFailTogetherShareOneRefresh(t *testing.T) {
	for name, access := range map[string]string{"new access token": newAccess, "same access token": oldAccess} {
		t.Run(name, func(t *testing.T) {
			var exchanges, sent atomic.Int32
			rt := newRefresher(t, func(w http.ResponseWriter, _ *http.Request) {
				n := exchanges.Add(1)
				_, _ = fmt.Fprintf(w, `{"access_token":%q,"refresh_token":"refresh-%d","expires_in":3600}`, access, n)
			})
			both := make(chan struct{})
			rt.base = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				switch n := sent.Add(1); {
				case n <= 2: // refuse both, once both have read the old set
					if n == 2 {
						close(both)
					}
					<-both
					rec.WriteHeader(http.StatusUnauthorized)
				case r.Header.Get("Authorization") != "Bearer "+access:
					rec.WriteHeader(http.StatusForbidden)
				}
				return rec.Result(), nil
			})
			codes := make(chan int, 2)
			for range 2 {
				go func() {
					req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://mcp.invalid", nil)
					resp, err := rt.RoundTrip(req)
					if err != nil {
						t.Error(err)
						codes <- 0
						return
					}
					_ = resp.Body.Close()
					codes <- resp.StatusCode
				}()
			}
			if a, b := <-codes, <-codes; a != http.StatusOK || b != http.StatusOK {
				t.Errorf("the requests got %d and %d", a, b)
			}
			if got := rt.stored(t); exchanges.Load() != 1 || got.AccessToken != access || got.RefreshToken != "refresh-1" {
				t.Errorf("%d exchanges, stored the first result: %t", exchanges.Load(), got.RefreshToken == "refresh-1")
			}
		})
	}
}
