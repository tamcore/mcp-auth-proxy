package webui

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/egress"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	marker      = "SENTINEL"
	summaryName = "summary"
)

// markedURL has a marker in each part of an address that can have a credential.
func markedURL(base string) string {
	scheme, host, _ := strings.Cut(base, "://")
	return scheme + "://" + marker + ":" + marker + "@" + host + "/" + marker + "?key=" + marker
}

// newSummaryUI has a configured command and a configured address, both with
// markers, and a server that refuses everything. It returns the log.
func newSummaryUI(t *testing.T, server string) (*store.Store, *httptest.Server, *bytes.Buffer) {
	t.Helper()
	st, ts, _, ui := newTestWebUI(t, func(c *config.Config) {
		c.Upstreams = append(c.Upstreams,
			config.UpstreamConfig{Name: "program", Command: []string{"/opt/" + marker + "/runner", "--token", marker}},
			config.UpstreamConfig{Name: "address", URL: markedURL(server)})
	})
	logs := &bytes.Buffer{}
	ui.logger = slog.New(slog.NewJSONHandler(logs, nil))
	return st, ts, logs
}

func wantNoMarker(t *testing.T, where, text string) {
	t.Helper()
	if i := strings.Index(text, marker); i >= 0 {
		t.Errorf("%s has a marker after %q", where, text[max(0, i-60):i])
	}
}

func TestConnectionSummariesHaveNoSecret(t *testing.T) {
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, marker, http.StatusForbidden)
	}))
	t.Cleanup(refusing.Close)
	st, ts, logs := newSummaryUI(t, refusing.URL)
	user := seedUser(t, st, testAlice, linkPw)
	own := &store.UserUpstream{ID: "us_summary", UserID: user.ID, Name: summaryName, URL: markedURL("https://own.example"),
		CreatedAt: time.Now().UTC()}
	if err := st.CreateUserUpstream(t.Context(), own); err != nil {
		t.Fatal(err)
	}
	cookie := login(t, ts, testAlice, linkPw)
	page := portalBody(t, ts, cookie)
	wantNoMarker(t, "the portal", page)
	for _, want := range []string{"command: runner<", ">" + refusing.URL + "/…<", ">https://own.example/…<"} {
		if !strings.Contains(page, want) {
			t.Errorf("the portal does not show %s", want)
		}
	}
	code, tools := bodyOf(t, ts, cookie, "/portal/upstream/tools?name=address")
	if code != http.StatusBadGateway || !strings.Contains(tools, "Could not reach address.") {
		t.Errorf("tools: status %d, %s", code, tools)
	}
	wantNoMarker(t, "the tools answer", tools)
	wantNoMarker(t, "the log", logs.String())
	if !strings.Contains(logs.String(), `"upstream":"address"`) || !strings.Contains(logs.String(), "Forbidden") {
		t.Error("the log does not name the server and the reason")
	}
}

func bodyOf(t *testing.T, ts *httptest.Server, cookie *http.Cookie, path string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(cookie)
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body bytes.Buffer
	if _, err := body.ReadFrom(resp.Body); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body.String()
}

// ntfyAnswering answers the health check and, if that works, refuses the
// message. All its texts have a marker.
func ntfyAnswering(t *testing.T, health int, body string) (address string, published *atomic.Int32) {
	t.Helper()
	published = new(atomic.Int32)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/v1/health") {
			w.WriteHeader(health)
			_, _ = w.Write([]byte(body))
			return
		}
		published.Add(1)
		http.Error(w, marker, http.StatusForbidden)
	}))
	t.Cleanup(ts.Close)
	return ts.URL, published
}

func TestFailedPushTargetNamesTheCause(t *testing.T) {
	const healthy = `{"healthy":true}`
	refusing, published := ntfyAnswering(t, http.StatusOK, healthy)
	closed, notPublished := ntfyAnswering(t, http.StatusForbidden, marker)
	down, _ := ntfyAnswering(t, http.StatusServiceUnavailable, healthy)
	malformed, _ := ntfyAnswering(t, http.StatusOK, marker)
	gone404 := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(gone404.Close)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	st, ts, logs := newSummaryUI(t, refusing)
	seedUser(t, st, testAlice, linkPw)
	cookie := login(t, ts, testAlice, linkPw)
	for name, tc := range map[string]struct{ server, want string }{
		"refused message": {refusing, "test push failed: it answered 403 Forbidden."},
		"refused check":   {closed, closed + " failed its health check: it answered 403 Forbidden."},
		"server down":     {down, down + " failed its health check: it answered 503 Service Unavailable."},
		"no health page":  {gone404.URL, "is not an ntfy server (no healthy /v1/health): it answered 404 Not Found"},
		"malformed check": {malformed, malformed + " is not an ntfy server"},
		"no server":       {gone.URL, "could not reach " + gone.URL + ": it refused the connection."},
		"credentials":     {markedURL(refusing), "enter the ntfy server&#39;s base URL"},
	} {
		logs.Reset()
		form := url.Values{urlField: {tc.server}, topicField: {"t"}, tokenModeField: {tokenReplace}, tokenField: {marker}}
		code, body := postForm(t, ts, cookie, "/portal/notify", form)
		if code != http.StatusBadRequest || !strings.Contains(body, tc.want) {
			t.Errorf("%s: status %d, or the page does not say %q", name, code, tc.want)
		}
		wantNoMarker(t, name+": the page", body)
		wantNoMarker(t, name+": the log", logs.String())
		if !strings.Contains(logs.String(), "push target rejected") {
			t.Errorf("%s: nothing in the log", name)
		}
	}
	if published.Load() != 1 || notPublished.Load() != 0 {
		t.Errorf("%d messages to the healthy server, %d after a failed check", published.Load(), notPublished.Load())
	}
}

func TestBlockedAddressIsNotNamed(t *testing.T) {
	st, ts, _, ui := newTestWebUI(t, func(c *config.Config) {
		c.EgressAllow = egress.Allow{Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	})
	logs := &bytes.Buffer{}
	ui.logger = slog.New(slog.NewJSONHandler(logs, nil))
	seedUser(t, st, testAlice, linkPw)
	form := url.Values{urlField: {"https://127.0.0.1:1"}, topicField: {"t"}}
	_, body := postForm(t, ts, login(t, ts, testAlice, linkPw), "/portal/notify", form)
	if !strings.Contains(body, "its address is not public, and the proxy does not allow it") {
		t.Error("the page does not name the cause")
	}
}

// oddTokenServer refuses every request with a reason phrase and a body of its
// own.
func oddTokenServer(t *testing.T) string {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 400 %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			marker, len(marker), marker)
	}))
	t.Cleanup(ts.Close)
	return ts.URL
}

func TestFailedLinkRepeatsNoProviderText(t *testing.T) {
	tokenURL := oddTokenServer(t)
	st, ts, _, ui := newTestWebUI(t, func(c *config.Config) {
		c.Upstreams = append(c.Upstreams, config.UpstreamConfig{Name: garmin, URL: "https://g.example/mcp",
			OAuth: &config.UpstreamOAuthConfig{AuthorizeURL: "https://idp.example/authorize", TokenURL: tokenURL,
				ClientID: "cid"}})
	})
	logs := &bytes.Buffer{}
	ui.logger = slog.New(slog.NewJSONHandler(logs, nil))
	seedUser(t, st, testAlice, linkPw)
	cookie := login(t, ts, testAlice, linkPw)
	for name, tc := range map[string]struct {
		answer url.Values
		page   string
		log    []string
	}{
		"refused code": {url.Values{"code": {"c"}}, "Linking garmin failed. Try again later.",
			[]string{`"upstream":"garmin"`, "it answered 400 Bad Request"}},
		"known error": {url.Values{errorField: {"access_denied"}}, "for garmin failed: access_denied", nil},
		"unknown error": {url.Values{errorField: {strings.ToLower(marker)}},
			"for garmin failed: unknown error", nil},
	} {
		logs.Reset()
		authorize, err := url.Parse(postLink(t, ts, cookie, garmin))
		if err != nil {
			t.Fatal(err)
		}
		tc.answer.Set("state", authorize.Query().Get("state"))
		_, body := bodyOf(t, ts, cookie, "/portal/upstream/callback?"+tc.answer.Encode())
		if !strings.Contains(body, tc.page) {
			t.Errorf("%s: the page does not say %q", name, tc.page)
		}
		for _, want := range tc.log {
			if !strings.Contains(logs.String(), want) {
				t.Errorf("%s: the log does not have %q", name, want)
			}
		}
		wantNoMarker(t, name+": the page", strings.ToUpper(body))
		wantNoMarker(t, name+": the log", strings.ToUpper(logs.String()))
	}
}

func TestLinkErrorKeepsOnlyACode(t *testing.T) {
	const unknown = "unknown error"
	for in, want := range map[string]string{"invalid_scope": "invalid_scope", "server_error": "server_error",
		marker + " text": unknown, "synthetic_marker": unknown, "": unknown} {
		if got := linkError(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
