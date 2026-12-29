package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// The stateless server can still run the tool even when listing tools fails.
type reportServer struct {
	directTransport
	calls, discovery atomic.Int32
	failure          atomic.Int32
	delay            time.Duration
}

func (s *reportServer) RoundTrip(r *http.Request) (*http.Response, error) {
	if isToolsCall(r) {
		s.calls.Add(1)
	} else {
		s.discovery.Add(1)
		time.Sleep(s.delay)
		if code := s.failure.Load(); code != 0 {
			rec := httptest.NewRecorder()
			rec.WriteHeader(int(code))
			return rec.Result(), nil
		}
	}
	return s.directTransport.RoundTrip(r)
}

func (s *reportServer) report(hint *mcp.ToolAnnotations) {
	// A server can ask the SDK to cache its listing for longer than a
	// read-only grant can trust the hint. A refresh must reach the server.
	srv := mcp.NewServer(&mcp.Implementation{Name: ghServer, Version: "1"}, &mcp.ServerOptions{
		SetCacheable: func(_ context.Context, _ mcp.Request, c *mcp.Cacheable) { c.TTLMs = 600_000 },
	})
	mcp.AddTool(srv, &mcp.Tool{Name: ghSearch, Annotations: hint}, func(context.Context, *mcp.CallToolRequest,
		struct {
			Q string `json:"q"`
		}) (*mcp.CallToolResult, any, error) {
		return textResult("ran " + ghSearch), nil, nil
	})
	s.handler.Store(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
}

func scheduledReport(t *testing.T) (*ruleEnv, *reportServer, *mcp.ClientSession, store.ToolTarget) {
	t.Helper()
	const url = "http://reports/"
	s := &reportServer{}
	s.report(&mcp.ToolAnnotations{ReadOnlyHint: true})
	transport := &http.Transport{}
	transport.RegisterProtocol("http", s)
	e := newRuleEnvAt(t, url)
	e.pool = upstream.NewPool(identified(config.UpstreamConfig{Name: ghServer, URL: url}), e.store,
		&http.Client{Transport: transport}, e.logger)
	t.Cleanup(func() {
		for _, u := range e.pool.All() {
			_ = u.Close()
		}
	})
	target := scheduledSearch(t, e)
	client := e.client(chatKey)
	s.discovery.Store(0)
	return e, s, client, target
}

func TestScheduledSearchRequiresRecentSuccessfulDiscovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, s, client, _ := scheduledReport(t)
		e.want(client, ghSearch, true)
		time.Sleep(time.Minute)
		e.want(client, ghSearch, true)
		e.want(client, ghSearch, true)
		if n := s.discovery.Load(); n != 1 {
			t.Errorf("expected a single refresh for an unchanged list, got %d", n)
		}
		time.Sleep(time.Minute)
		s.failure.Store(http.StatusServiceUnavailable)
		e.want(client, ghSearch, false)
		e.want(client, ghSearch, false) // an attempted refresh is not a successful one
		s.failure.Store(0)
		s.report(nil)
		e.want(client, ghSearch, false)
		if s.calls.Load() != 3 {
			t.Fatalf("forwarded %d calls", s.calls.Load())
		}
		e.noSession(chatKey)
	})
}

func TestScheduledSearchLosesHintWithoutReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, s, client, _ := scheduledReport(t)
		time.Sleep(time.Minute)
		s.report(&mcp.ToolAnnotations{ReadOnlyHint: false})
		e.want(client, ghSearch, false)
		e.want(client, ghSearch, false)
		if s.calls.Load() != 0 || s.discovery.Load() != 1 {
			t.Fatalf("calls=%d, discovery=%d", s.calls.Load(), s.discovery.Load())
		}
	})
}

func TestScheduledSearchWindowClosesDuringRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, s, client, _ := scheduledReport(t)
		schedules, err := e.store.ListSchedules(t.Context(), annID)
		if err != nil {
			t.Fatal(err)
		}
		schedules[0].Minutes = 2
		if err := e.store.SaveSchedule(t.Context(), schedules[0]); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2*time.Minute - time.Second)
		s.delay = 2 * time.Second
		e.want(client, ghSearch, false)
		if s.calls.Load() != 0 || s.discovery.Load() != 1 {
			t.Fatalf("calls=%d, discovery=%d", s.calls.Load(), s.discovery.Load())
		}
	})
}

func TestIndependentRuleDoesNotNeedFreshHints(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, s, client, target := scheduledReport(t)
		time.Sleep(time.Minute)
		s.failure.Store(http.StatusServiceUnavailable)
		other := &store.ToolRule{ID: "r_unrestricted", UserID: annID, AllKeys: true, CreatedAt: time.Now(),
			Tools: []store.ToolTarget{target}}
		if err := e.store.SaveToolRule(t.Context(), other, true); err != nil {
			t.Fatal(err)
		}
		e.want(client, ghSearch, true)
		if s.calls.Load() != 1 || s.discovery.Load() != 0 {
			t.Fatalf("calls=%d, discovery=%d", s.calls.Load(), s.discovery.Load())
		}
	})
}

func TestScheduledSearchWaitsForBackgroundDiscovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, s, client, _ := scheduledReport(t)
		u, err := e.pool.Get(ghServer)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Minute)
		s.report(nil)
		s.delay = 2 * time.Second
		u.CheckTools()
		synctest.Wait()
		e.want(client, ghSearch, false)
		if s.calls.Load() != 0 || s.discovery.Load() != 1 {
			t.Fatalf("calls=%d, discovery=%d", s.calls.Load(), s.discovery.Load())
		}
	})
}

func TestScheduledSearchLimitsDiscoveryWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, s, client, _ := scheduledReport(t)
		time.Sleep(time.Minute)
		s.delay = time.Minute
		start := time.Now()
		e.want(client, ghSearch, false)
		if s.calls.Load() != 0 || time.Since(start) > 15*time.Second {
			t.Fatalf("calls=%d, waited=%v", s.calls.Load(), time.Since(start))
		}
		time.Sleep(time.Minute)
		if s.calls.Load() != 0 {
			t.Fatal("late discovery sent the call")
		}
	})
}

type refreshingReport struct {
	reportServer
	reject bool
}

func (s *refreshingReport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == "token" {
		time.Sleep(2 * time.Second)
		rec := httptest.NewRecorder()
		_, _ = rec.WriteString(`{"access_token":"refreshed","refresh_token":"rotated"}`)
		return rec.Result(), nil
	}
	if s.reject && isToolsCall(r) {
		s.reject = false
		rec := httptest.NewRecorder()
		rec.WriteHeader(http.StatusUnauthorized)
		return rec.Result(), nil
	}
	return s.reportServer.RoundTrip(r)
}

// A refresh can span the last second of either a schedule or the hint's
// lifetime. This applies both to the initial request and to the retry on 401.
func TestScheduledSearchRechecksAfterTokenRefresh(t *testing.T) {
	for _, tc := range []struct {
		name            string
		retry, readOnly bool
	}{
		{"window", false, false}, {"window on retry", true, false},
		{"hint", false, true}, {"hint on retry", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &refreshingReport{reject: tc.retry}
				e := newRefreshingReport(t, s)
				defer e.ForgetUser(annID)
				scheduledSearch(t, e.ruleEnv)
				client := e.client(chatKey)
				if !tc.readOnly {
					schedules, err := e.store.ListSchedules(t.Context(), annID)
					if err != nil {
						t.Fatal(err)
					}
					schedules[0].Minutes = 1
					schedules[0].ReadOnly = false
					if err := e.store.SaveSchedule(t.Context(), schedules[0]); err != nil {
						t.Fatal(err)
					}
				}
				time.Sleep(59 * time.Second)
				e.want(client, ghSearch, false)
				if s.calls.Load() != 0 || s.reject {
					t.Fatalf("calls=%d, rejection pending=%v", s.calls.Load(), s.reject)
				}
				e.noSession(chatKey)
			})
		})
	}
}

func newRefreshingReport(t *testing.T, s *refreshingReport) *linkEnv {
	t.Helper()
	const url = "http://reports/"
	s.report(&mcp.ToolAnnotations{ReadOnlyHint: true})
	transport := &http.Transport{}
	transport.RegisterProtocol("http", s)
	cfg := config.UpstreamConfig{Name: ghServer, URL: url, OAuth: &config.UpstreamOAuthConfig{
		AuthorizeURL: "http://login/", TokenURL: "http://token/", ClientID: "c",
	}}
	e := &linkEnv{ruleEnv: newRuleEnvAt(t, url), server: cfg}
	e.pool = upstream.NewPool(identified(cfg), e.store, &http.Client{Transport: transport}, e.logger)
	ttl := 80 * time.Second // within 30 seconds of expiry when the call starts
	if s.reject {
		ttl = time.Hour
	}
	e.link(annID, "old", time.Now().Add(ttl))
	return e
}

func TestScheduledSearchRecoversFromClosedHTTPConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, s, client, _ := scheduledReport(t)
		time.Sleep(time.Minute)
		s.failure.Store(http.StatusNotFound) // the SDK marks this connection unusable
		e.want(client, ghSearch, false)
		s.failure.Store(0)
		e.want(client, ghSearch, true)
		if s.calls.Load() != 1 {
			t.Fatalf("calls after recovery: %d", s.calls.Load())
		}
	})
}

type slowReport struct {
	reportServer
	cancelled atomic.Bool
}

func (s *slowReport) RoundTrip(r *http.Request) (*http.Response, error) {
	if isToolsCall(r) {
		s.calls.Add(1)
		<-r.Context().Done()
		return nil, r.Context().Err()
	}
	if s.calls.Load() != 0 && r.Method == http.MethodPost {
		var msg struct{ Method string }
		if json.NewDecoder(r.Body).Decode(&msg) == nil && msg.Method == "notifications/cancelled" {
			s.cancelled.Store(true)
		}
		rec := httptest.NewRecorder()
		rec.WriteHeader(http.StatusAccepted)
		return rec.Result(), nil
	}
	return s.reportServer.RoundTrip(r)
}

func TestReadOnlyHintExpiryAllowsCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &slowReport{}
		s.report(&mcp.ToolAnnotations{ReadOnlyHint: true})
		tr := &http.Transport{}
		tr.RegisterProtocol("http", s)
		cfg := config.UpstreamConfig{Name: ghServer, URL: "http://reports/"}
		u := upstream.NewFromConfig(cfg, nil, &http.Client{Transport: tr}, nil)
		defer func() { _ = u.Close() }()
		if err := u.Connect(t.Context()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(59 * time.Second)
		ctx, cancel := context.WithTimeout(upstream.RequireReadOnly(t.Context()), 2*time.Second)
		defer cancel()
		_, err := u.Call(ctx, ghSearch, nil)
		synctest.Wait()
		if err == nil || !s.cancelled.Load() || s.calls.Load() != 1 {
			t.Fatalf("calls=%d, cancelled=%v, error=%v", s.calls.Load(), s.cancelled.Load(), err)
		}
	})
}

func TestScheduledSearchRecoversOnFirstApprovedRetry(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusUnsupportedMediaType,
		http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, s, client, _ := scheduledReport(t)
				time.Sleep(time.Minute)
				s.failure.Store(int32(code))
				e.want(client, ghSearch, false)
				s.failure.Store(0)
				args := map[string]any{otpArg: e.ntf.last().PendingOTP}
				if msg, bad := callText(t, client, AuthToolName, args); bad {
					t.Fatal(msg)
				}
				e.want(client, ghSearch, true)
				if s.calls.Load() != 1 {
					t.Fatalf("calls after approval: %d", s.calls.Load())
				}
				if (code == http.StatusTooManyRequests || code == http.StatusServiceUnavailable) && s.discovery.Load() != 1 {
					t.Fatal("a temporary failure discarded the cached connection")
				}
			})
		})
	}
}
