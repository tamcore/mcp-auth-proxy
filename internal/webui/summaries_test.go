package webui

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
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

// TestFailedPushTargetNamesTheCause has a server that is healthy but refuses
// the message with its own text, and other failures.
func TestFailedPushTargetNamesTheCause(t *testing.T) {
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/v1/health") {
			_, _ = w.Write([]byte(`{"healthy":true}`))
			return
		}
		http.Error(w, marker, http.StatusForbidden)
	}))
	t.Cleanup(refusing.Close)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	st, ts, logs := newSummaryUI(t, refusing.URL)
	seedUser(t, st, testAlice, linkPw)
	cookie := login(t, ts, testAlice, linkPw)
	for name, tc := range map[string]struct{ server, want string }{
		"refused message":   {refusing.URL, "test push failed: it answered 403 Forbidden."},
		"no server":         {gone.URL, "could not reach " + gone.URL + ": it refused the connection."},
		"not a ntfy server": {ts.URL, ts.URL + " is not an ntfy server"},
		"credentials":       {markedURL(refusing.URL), "enter the ntfy server&#39;s base URL"},
	} {
		logs.Reset()
		form := url.Values{urlField: {tc.server}, topicField: {"t"}, tokenModeField: {tokenReplace}, "token": {marker}}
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

func TestLinkErrorKeepsOnlyACode(t *testing.T) {
	const unknown = "unknown error"
	for in, want := range map[string]string{"access_denied": "access_denied", marker + " text": unknown,
		"": unknown, strings.Repeat("a", 41): unknown} {
		if got := linkError(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
