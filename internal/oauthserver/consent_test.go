package oauthserver

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/ui"
)

// openConsent returns the hidden fields of the rendered consent page.
func openConsent(t *testing.T, s *Server, q url.Values) url.Values {
	t.Helper()
	rec := httptest.NewRecorder()
	s.HandleAuthorize(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("authorize: %d", rec.Code)
	}
	return hiddenFields(t, rec.Body.String())
}

func submitConsent(s *Server, form url.Values) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/oauth/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.HandleConsent(rec, req)
	return rec
}

func wantKeys(t *testing.T, s *Server, n int) []*store.Key {
	t.Helper()
	keys, err := s.store.ListKeys(t.Context())
	if err != nil || len(keys) != n {
		t.Fatalf("%d keys, want %d, %v", len(keys), n, err)
	}
	return keys
}

// withAccounts gives alice and bob one server each and returns a function that
// changes who is logged in; nil stands for a failed lookup.
func withAccounts(t *testing.T, s *Server) (alice, bob *store.User, login func(*store.User)) {
	t.Helper()
	s.cfg.Upstreams = []config.UpstreamConfig{
		{Name: "for-alice", URL: "https://mcp.example/a", Users: []string{"alice"}},
		{Name: "for-bob", URL: "https://mcp.example/b", Users: []string{"bob"}},
	}
	users := map[string]*store.User{}
	for _, name := range []string{"alice", "bob"} {
		users[name] = &store.User{ID: "u_" + name, Username: name}
		if err := s.store.CreateUser(t.Context(), users[name]); err != nil {
			t.Fatal(err)
		}
	}
	current := users["alice"]
	s.CurrentUser = func(*http.Request) *store.User { return current }
	return users["alice"], users["bob"], func(u *store.User) { current = u }
}

func TestConsentNamesAccountServersAndSession(t *testing.T) {
	s := newTestServer(t)
	withAccounts(t, s)
	rec := httptest.NewRecorder()
	s.HandleAuthorize(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authorizeQuery("v").Encode(), nil))
	body := rec.Body.String()
	for _, text := range []string{">alice<", ">for-alice<", "a session of " + ui.FormatDuration(s.cfg.SessionTTL),
		"It does not authorize tool calls."} {
		if !strings.Contains(body, text) {
			t.Errorf("consent page does not say %q", text)
		}
	}
	if strings.Contains(body, "for-bob") {
		t.Error("consent page names a server of another user")
	}
}

func TestConsentGrantsOnlyWhatThePageShowed(t *testing.T) {
	s := newTestServer(t)
	alice, bob, login := withAccounts(t, s)
	form := openConsent(t, s, authorizeQuery("v"))
	form.Set("label", "tablet")
	unbound := maps.Clone(form)
	delete(unbound, "grantee")
	servers := s.cfg.Upstreams
	more := append(slices.Clone(servers), config.UpstreamConfig{Name: "new", URL: "https://mcp.example/n"})
	for name, tc := range map[string]struct {
		user    *store.User
		servers []config.UpstreamConfig
		form    url.Values
		status  int
	}{
		"another account":     {bob, servers, form, http.StatusConflict},
		"another server list": {alice, more, form, http.StatusConflict},
		"no grantee":          {alice, servers, unbound, http.StatusConflict},
		"failed lookup":       {nil, servers, form, http.StatusInternalServerError},
	} {
		login(tc.user)
		s.cfg.Upstreams = tc.servers
		rec := submitConsent(s, tc.form)
		if rec.Code != tc.status || rec.Header().Get("Location") != "" {
			t.Errorf("%s: status %d, want %d without a redirect", name, rec.Code, tc.status)
		}
		if tc.status == http.StatusConflict && !strings.Contains(rec.Body.String(), "Nothing was granted") {
			t.Errorf("%s: the page does not explain the refusal", name)
		}
	}
	wantKeys(t, s, 0)

	login(alice)
	s.cfg.Upstreams = servers
	if rec := submitConsent(s, form); rec.Code != http.StatusFound {
		t.Fatalf("same account: status %d", rec.Code)
	}
	key := wantKeys(t, s, 1)[0]
	if key.UserID == nil || *key.UserID != alice.ID || !slices.Equal(key.Upstreams, []string{"for-alice"}) {
		t.Errorf("the key belongs to %v with %v", key.UserID, key.Upstreams)
	}
}

func TestChangedConsentPageShowsTheNewAccount(t *testing.T) {
	s := newTestServer(t)
	_, bob, login := withAccounts(t, s)
	form := openConsent(t, s, authorizeQuery("v"))
	form.Set("label", "tablet")
	login(bob)
	page := submitConsent(s, form).Body.String()
	for _, want := range []string{">bob<", ">for-bob<", `value="tablet"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the new page does not show %s", want)
		}
	}
	if rec := submitConsent(s, hiddenFields(t, page)); rec.Code != http.StatusFound {
		t.Fatalf("second decision: status %d", rec.Code)
	}
	if key := wantKeys(t, s, 1)[0]; key.UserID == nil || *key.UserID != bob.ID {
		t.Errorf("the key belongs to %v", key.UserID)
	}

	login(nil)
	rec := httptest.NewRecorder()
	s.HandleAuthorize(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authorizeQuery("v").Encode(), nil))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("page after a failed lookup: status %d", rec.Code)
	}
}

func TestConsentPromisesTheSessionThatTheGateGrants(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for ttl, promised := range map[time.Duration]string{
		500 * time.Millisecond: "500ms", 1500 * time.Millisecond: "1.5s", 90 * time.Second: "1m30s",
		config.DefaultSessionTTL: "8h",
	} {
		s := newTestServer(t)
		s.cfg.SessionTTL = ttl
		rec := httptest.NewRecorder()
		s.HandleAuthorize(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authorizeQuery("v").Encode(), nil))
		if !strings.Contains(rec.Body.String(), "a session of "+promised+" ") {
			t.Errorf("%v: the page does not promise %s", ttl, promised)
		}
		if rec := submitConsent(s, hiddenFields(t, rec.Body.String())); rec.Code != http.StatusFound {
			t.Fatalf("%v: status %d", ttl, rec.Code)
		}
		g := gate.New(gate.Options{Store: s.store, DefaultTTL: ttl, SignSecret: []byte("s"),
			Now: func() time.Time { return now }})
		end, err := g.Authorize(t.Context(), wantKeys(t, s, 1)[0], store.AllServers(), time.Time{}, false)
		if err != nil || ui.FormatDuration(end.Expires.Sub(now)) != promised {
			t.Errorf("%v: the session lasts %v, promised %s, %v", ttl, end.Expires.Sub(now), promised, err)
		}
	}
}

func TestConsentKeyFollowsALaterSessionTTL(t *testing.T) {
	s := newTestServer(t)
	s.cfg.SessionTTL = config.DefaultSessionTTL
	if rec := submitConsent(s, openConsent(t, s, authorizeQuery("v"))); rec.Code != http.StatusFound {
		t.Fatalf("status %d", rec.Code)
	}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	restarted := gate.New(gate.Options{Store: s.store, DefaultTTL: time.Hour, SignSecret: []byte("s"),
		Now: func() time.Time { return now }})
	end, err := restarted.Authorize(t.Context(), wantKeys(t, s, 1)[0], store.AllServers(), time.Time{}, false)
	if err != nil || end.Expires.Sub(now) != time.Hour {
		t.Errorf("the session lasts %v after session_ttl changed to 1h, %v", end.Expires.Sub(now), err)
	}
}

func TestCancelledConsentCreatesNothing(t *testing.T) {
	s := newTestServer(t)
	form := openConsent(t, s, authorizeQuery("v"))
	form.Set("decision", "cancel")
	want := testRedirect + "?error=access_denied&iss=" + url.QueryEscape(s.cfg.BaseURL) + "&state=st1"
	if got := submitConsent(s, form).Header().Get("Location"); got != want {
		t.Error("cancel does not tell the registered client access_denied with its state")
	}
	form.Set("redirect_uri", "https://evil.example/cb")
	if rec := submitConsent(s, form); rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
		t.Errorf("cancel with an unknown address: status %d", rec.Code)
	}
	wantKeys(t, s, 0)
}
