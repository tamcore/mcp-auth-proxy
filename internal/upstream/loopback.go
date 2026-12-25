package upstream

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
)

const (
	callbackTimeout = 5 * time.Minute
	// answerTimeout bounds the wait for the answer to the browser, which can also
	// hold spare connections open.
	answerTimeout = 2 * time.Second
)

// loopback receives the OAuth callback of one link on a random local port. The
// browser gets its answer after finish, when the result is known.
type loopback struct {
	srv     *http.Server
	port    int
	queries chan string
	result  chan error
	used    atomic.Bool
}

func startLoopback(name string) (*loopback, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("upstream: loopback listen: %w", err)
	}
	l := &loopback{port: ln.Addr().(*net.TCPAddr).Port, queries: make(chan string, 1), result: make(chan error, 1)}
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		if !l.used.CompareAndSwap(false, true) {
			http.Error(w, "This link was already answered.", http.StatusConflict)
			return
		}
		l.queries <- r.URL.RawQuery
		if err := <-l.result; err != nil {
			http.Error(w, "Not linked. The terminal shows the reason. You can close this tab.", http.StatusBadGateway)
			return
		}
		// Plain text: the server ends with this answer, so a page could not load its style.
		_, _ = fmt.Fprintf(w, "Linked upstream %q. You can close this tab.\n", name)
	})
	l.srv = &http.Server{Handler: mux}
	go func() { _ = l.srv.Serve(ln) }()
	return l, nil
}

// finish answers the browser, if it came back, and ends the server.
func (l *loopback) finish(result error) {
	l.result <- result
	ctx, cancel := context.WithTimeout(context.Background(), answerTimeout)
	defer cancel()
	if err := l.srv.Shutdown(ctx); err != nil {
		_ = l.srv.Close()
	}
}

// waitForCode blocks until the callback arrives or the context ends, and
// verifies the issuer and the state parameter.
func (l *loopback) waitForCode(ctx context.Context, wantState string, cfg *config.UpstreamOAuthConfig) (string, error) {
	select {
	case query := <-l.queries:
		q, err := cfg.Answer(query)
		if err != nil {
			return "", fmt.Errorf("upstream: %w", err)
		}
		if e := q.Get("error"); e != "" {
			return "", fmt.Errorf("upstream: authorize error: %s", e)
		}
		if q.Get("code") == "" {
			return "", errors.New("upstream: callback missing code")
		}
		if q.Get("state") != wantState {
			return "", errors.New("upstream: state mismatch")
		}
		return q.Get("code"), nil
	case <-ctx.Done():
		return "", ctx.Err()
	case <-time.After(callbackTimeout):
		return "", errors.New("upstream: timed out waiting for browser callback")
	}
}
