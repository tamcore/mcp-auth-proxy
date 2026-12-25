package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	oldAccess, newAccess, oldRefresh = "access-old", "access-new", "refresh-old"
	rotatingName                     = "rotating"
)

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
	cfg := config.UpstreamConfig{Name: rotatingName, URL: "http://mcp.invalid", OAuth: &config.UpstreamOAuthConfig{
		AuthorizeURL: unusedAuthorize, TokenURL: ts.URL, ClientID: testClientID}}
	tok := &store.UpstreamToken{Upstream: rotatingName, Server: cfg.TokenServer(), AccessToken: oldAccess,
		RefreshToken: oldRefresh}
	if err := st.SaveUpstreamToken(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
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

func TestRefreshDoesNotUndoAChangeOfTheLink(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(st *store.Store) error
		want   string // the access token afterwards, empty for none
	}{
		"unlinked": {func(st *store.Store) error { return st.DeleteUpstreamToken(t.Context(), rotatingName, "") }, ""},
		"linked again": {func(st *store.Store) error {
			return st.SaveUpstreamToken(t.Context(), &store.UpstreamToken{Upstream: rotatingName, AccessToken: "other-account",
				RefreshToken: "other-refresh"})
		}, "other-account"},
		"linked again with the same tokens": {func(st *store.Store) error {
			later := time.Now().Add(time.Hour)
			return st.SaveUpstreamToken(t.Context(), &store.UpstreamToken{Upstream: rotatingName, AccessToken: oldAccess,
				RefreshToken: oldRefresh, ExpiresAt: &later})
		}, oldAccess},
		"unchanged": {func(*store.Store) error { return nil }, newAccess},
	} {
		received, release := make(chan struct{}), make(chan struct{})
		rt := newRefresher(t, func(w http.ResponseWriter, _ *http.Request) {
			close(received)
			<-release
			sendNewToken(w)
		})
		rt.up.logger = slog.New(slog.DiscardHandler)
		if _, err := rt.up.store.DB().ExecContext(t.Context(), `UPDATE upstream_tokens SET expires_at = ?`,
			store.FormatTime(time.Now().Add(-time.Hour))); err != nil {
			t.Fatal(err)
		}
		type answer struct {
			token string
			err   error
		}
		answers := make(chan answer, 1)
		go func() {
			token, err := rt.token(t.Context())
			answers <- answer{token.AccessToken, err}
		}()
		<-received
		if err := errors.Join(tc.change(rt.up.store), rt.up.store.BindUpstreamTokens(t.Context(),
			map[string]string{rotatingName: rt.up.cfg.TokenServer()})); err != nil {
			t.Fatal(err)
		}
		close(release)
		a := <-answers
		if a.token != tc.want || a.err != nil {
			t.Errorf("%s: the request uses %q, %v; want %q", name, a.token, a.err, tc.want)
		}
		tok, err := rt.up.store.GetUpstreamToken(t.Context(), rotatingName, "")
		if tc.want == "" && !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: the refresh restored the link: %v", name, err)
		}
		if tc.want != "" && (err != nil || tok.AccessToken != tc.want) {
			t.Errorf("%s: stored %+v, %v", name, tok, err)
		}
	}
}

func TestUnreadableLinkAfterARefreshUsesNoToken(t *testing.T) {
	var rt *authRoundTripper
	rt = newRefresher(t, func(w http.ResponseWriter, _ *http.Request) {
		// Another link whose expiry cannot be read.
		const relink = `UPDATE upstream_tokens SET access_token = 'other', expires_at = 'x',
			updated_at = '2026-01-01T00:00:00Z'`
		if _, err := rt.up.store.DB().ExecContext(context.Background(), relink); err != nil {
			t.Error(err)
		}
		sendNewToken(w)
	})
	rt.up.logger = slog.New(slog.DiscardHandler)
	if _, err := rt.up.store.DB().ExecContext(t.Context(), `UPDATE upstream_tokens SET expires_at = ?`,
		store.FormatTime(time.Now().Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	var forwarded atomic.Int32
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { forwarded.Add(1) }))
	t.Cleanup(mcpSrv.Close)
	resp, err := rt.up.httpClientWithAuth().Get(mcpSrv.URL)
	if err == nil {
		_ = resp.Body.Close()
	}
	if err == nil || forwarded.Load() != 0 {
		t.Errorf("%d requests were sent, %v", forwarded.Load(), err)
	}
}
