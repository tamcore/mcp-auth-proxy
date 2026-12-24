package oauthserver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/ui"
)

const (
	testClientID = "claude"
	testRedirect = "https://claude.ai/api/mcp/cb"
	testVerifier = "test-verifier-0123456789-abcdefghijklmnopqrstuvwxyz"
)

func testConfig() *config.Config {
	return &config.Config{
		BaseURL:    "http://proxy.local",
		ListenAddr: "127.0.0.1:0",
		StateDir:   "./data",
		SessionTTL: 8 * time.Hour,
		OAuth: config.OAuthConfig{
			TokenTTL:         24 * time.Hour,
			AuthorizeCodeTTL: 10 * time.Minute,
			Clients: []config.ClientConfig{{
				ClientID:     testClientID,
				Name:         "Claude",
				RedirectURIs: []string{testRedirect},
			}},
		},
		Upstreams: []config.UpstreamConfig{{Name: "echo", Command: []string{"x"}}},
	}
}

func newTestServer(t *testing.T) *Server {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s, err := New(context.Background(), st, testConfig(), ui.New(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func challengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func authorizeQuery(verifier string) url.Values {
	return url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientID},
		"redirect_uri":          {testRedirect},
		"code_challenge":        {challengeS256(verifier)},
		"code_challenge_method": {"S256"},
		"state":                 {"st1"},
	}
}

// consentAndGetCode runs authorize+consent and returns the issued code.
func consentAndGetCode(t *testing.T, s *Server, verifier string) string {
	t.Helper()
	q := authorizeQuery(verifier)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
	s.HandleAuthorize(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authorize: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "It does not authorize tool calls.") {
		t.Fatalf("consent page not honest: %s", rec.Body.String())
	}
	form := hiddenFields(t, rec.Body.String())
	form.Set("label", "Claude on laptop")
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/oauth/consent", strings.NewReader(form.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.HandleConsent(rec2, req2)
	if rec2.Code != http.StatusFound {
		t.Fatalf("consent: %d %s", rec2.Code, rec2.Body.String())
	}
	loc, err := url.Parse(rec2.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return loc.Query().Get("code")
}

var hiddenInput = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

// hiddenFields returns what a browser submits from the rendered consent form.
func hiddenFields(t *testing.T, page string) url.Values {
	t.Helper()
	form := url.Values{}
	for _, m := range hiddenInput.FindAllStringSubmatch(page, -1) {
		form.Set(m[1], html.UnescapeString(m[2]))
	}
	if len(form) == 0 {
		t.Fatal("consent page has no hidden fields")
	}
	return form
}

func TestRedirectURIWithQueryKeepsIt(t *testing.T) {
	const withQuery = "https://app.example/cb?tenant=a"
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := testConfig()
	cfg.OAuth.Clients[0].RedirectURIs = []string{withQuery}
	s, err := New(context.Background(), st, cfg, ui.New(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	q := authorizeQuery("v")
	q.Set("redirect_uri", withQuery)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/oauth/consent", strings.NewReader(q.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.HandleConsent(rec, req)
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := loc.Query(); got.Get("tenant") != "a" || got.Get("code") == "" || got.Get("state") != "st1" {
		t.Fatalf("redirect %q lost the registered query or the code", loc)
	}
}

func TestUsedAndExpiredCodesAreDropped(t *testing.T) {
	s := newTestServer(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	code := consentAndGetCode(t, s, "verifier-1")
	if _, ok := s.takeCode(code); !ok {
		t.Fatal("fresh code not accepted")
	}
	consentAndGetCode(t, s, "verifier-2")
	now = now.Add(time.Hour)
	consentAndGetCode(t, s, "verifier-3")
	if n := len(s.codes); n != 1 {
		t.Fatalf("%d codes kept in memory, want only the live one", n)
	}
}

func tokenForm(code, verifier string) url.Values {
	return url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirect},
		"client_id":     {testClientID},
		"code_verifier": {verifier},
	}
}

func TestAuthorizeFailClosedMatrix(t *testing.T) {
	s := newTestServer(t)
	base := authorizeQuery("v")
	mutate := map[string]func(q url.Values){
		"unknown client": func(q url.Values) { q.Set("client_id", "nope") },
		"bad redirect":   func(q url.Values) { q.Set("redirect_uri", "https://evil/cb") },
		"plain pkce":     func(q url.Values) { q.Set("code_challenge_method", "plain") },
		"missing method": func(q url.Values) { q.Del("code_challenge_method") },
		"missing chall":  func(q url.Values) { q.Del("code_challenge") },
		"short chall":    func(q url.Values) { q.Set("code_challenge", "abc") },
		"padded chall":   func(q url.Values) { q.Set("code_challenge", challengeS256("v")+"=") },
		"non-canonical chall": func(q url.Values) {
			q.Set("code_challenge", strings.Repeat("A", 42)+"B")
		},
		"non-b64url chall": func(q url.Values) {
			q.Set("code_challenge", strings.Repeat("+", 43))
		},
		"wrong resp type": func(q url.Values) { q.Set("response_type", "token") },
	}
	for name, m := range mutate {
		t.Run(name, func(t *testing.T) {
			q := authorizeQuery("v")
			m(q)
			rec := httptest.NewRecorder()
			s.HandleAuthorize(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("want 400, got %d", rec.Code)
			}
			var e map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e["error"] == "" {
				t.Fatalf("error body: %s", rec.Body.String())
			}
		})
	}
	_ = base
}

func TestFullFlowIssuesToken(t *testing.T) {
	s := newTestServer(t)
	verifier := testVerifier
	code := consentAndGetCode(t, s, verifier)
	if code == "" {
		t.Fatal("no code")
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenForm(code, verifier).Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.HandleToken(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("token: %d %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	tok, _ := resp["access_token"].(string)
	if !strings.HasPrefix(tok, "map_") {
		t.Fatalf("token prefix: %q", tok)
	}
	if resp["token_type"] != "Bearer" {
		t.Fatalf("token_type: %v", resp["token_type"])
	}
	if _, ok := resp["refresh_token"]; ok {
		t.Fatal("v1 must not issue refresh tokens")
	}
}

func TestTokenEndpointFailClosed(t *testing.T) {
	s := newTestServer(t)
	verifier := testVerifier
	code := consentAndGetCode(t, s, verifier)
	post := func(f url.Values) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		s.HandleToken(rec, req)
		return rec
	}
	if rec := post(tokenForm(code, strings.Repeat("w", 43))); rec.Code == http.StatusOK {
		t.Fatal("wrong verifier must fail")
	}
	// Reuse of the consumed code must fail (single-use): use a fresh code though,
	// because the wrong-verifier attempt consumed it.
	code2 := consentAndGetCode(t, s, verifier)
	if rec := post(tokenForm(code2, verifier)); rec.Code != http.StatusOK {
		t.Fatalf("valid exchange failed: %s", rec.Body.String())
	}
	if rec := post(tokenForm(code2, verifier)); rec.Code == http.StatusOK {
		t.Fatal("code reuse must fail")
	}
	bad := tokenForm("nonexistent", verifier)
	if rec := post(bad); rec.Code == http.StatusOK {
		t.Fatal("unknown code must fail")
	}
	wrongGrant := tokenForm(code, verifier)
	wrongGrant.Set("grant_type", "refresh_token")
	if rec := post(wrongGrant); rec.Code == http.StatusBadRequest {
		if !strings.Contains(rec.Body.String(), "unsupported_grant_type") {
			t.Fatalf("body %s", rec.Body.String())
		}
	} else {
		t.Fatal("refresh_token grant must be rejected")
	}
	mismatch := tokenForm(code, verifier)
	mismatch.Set("redirect_uri", "https://other/cb")
	if rec := post(mismatch); rec.Code == http.StatusOK {
		t.Fatal("redirect mismatch must fail")
	}
}

func TestAuthorizeErrorsDoNotRevealWhichClientsExist(t *testing.T) {
	s := newTestServer(t)
	describe := func(mutate func(url.Values)) string {
		q := authorizeQuery("v")
		mutate(q)
		rec := httptest.NewRecorder()
		s.HandleAuthorize(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil))
		return rec.Body.String()
	}
	unknown := describe(func(q url.Values) { q.Set("client_id", "nope") })
	wrongURI := describe(func(q url.Values) { q.Set("redirect_uri", "https://evil.example/cb") })
	if unknown != wrongURI {
		t.Fatalf("an unknown client and a wrong redirect_uri must look the same:\n%s\n%s", unknown, wrongURI)
	}
}

func TestTokenRejectsMalformedVerifier(t *testing.T) {
	s := newTestServer(t)
	for name, verifier := range map[string]string{
		"too short":    strings.Repeat("a", 42),
		"too long":     strings.Repeat("a", 129),
		"invalid char": strings.Repeat("a", 42) + "/",
	} {
		t.Run(name, func(t *testing.T) {
			code := consentAndGetCode(t, s, verifier)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenForm(code, verifier).Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			s.HandleToken(rec, req)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"invalid_request"`) {
				t.Fatalf("want 400 invalid_request, got %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestClientRemovedFromConfigIsPrunedWithItsTokens(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	code := consentAndGetCode(t, s, testVerifier)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenForm(code, testVerifier).Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.HandleToken(rec, req)
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	tok, _ := resp["access_token"].(string)
	at, err := s.store.AccessTokenByHash(ctx, store.HashSecret(tok), time.Now())
	if err != nil {
		t.Fatal(err)
	}

	cfg := testConfig()
	cfg.OAuth.Clients[0].ClientID = "other"
	s2, err := New(ctx, s.store, cfg, ui.New(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	s2.HandleAuthorize(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authorizeQuery("v").Encode(), nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("removed client must not authorize, got %d", rec.Code)
	}
	if _, err := s.store.AccessTokenByHash(ctx, store.HashSecret(tok), time.Now()); err != store.ErrNotFound {
		t.Fatalf("token of removed client must be gone, got %v", err)
	}
	if _, err := s.store.OAuthClientByID(ctx, "other"); err != nil {
		t.Fatalf("configured client must stay: %v", err)
	}
	if k, err := s.store.KeyByID(ctx, at.KeyID); err != nil || !k.Revoked() {
		t.Fatalf("identity key of removed client must be revoked, not deleted: %+v %v", k, err)
	}
}

func TestConsentNamesAccountServersAndSession(t *testing.T) {
	s := newTestServer(t)
	s.CurrentUser = func(*http.Request) *store.User { return &store.User{ID: "u_1", Username: "alice"} }
	rec := httptest.NewRecorder()
	s.HandleAuthorize(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authorizeQuery("v").Encode(), nil))
	want := append([]string{">alice<", "a session of " + ui.FormatDuration(s.cfg.SessionTTL),
		"It does not authorize tool calls."}, s.cfg.UpstreamNames()...)
	for _, text := range want {
		if !strings.Contains(rec.Body.String(), text) {
			t.Errorf("consent page does not say %q", text)
		}
	}
}

func TestCancelledConsentCreatesNothing(t *testing.T) {
	s := newTestServer(t)
	form := authorizeQuery("v")
	form.Set("decision", "cancel")
	form.Set("label", "Claude")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/oauth/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.HandleConsent(rec, req)
	if got, want := rec.Header().Get("Location"), testRedirect+"?error=access_denied&state=st1"; got != want {
		t.Errorf("redirect to %q, want %q", got, want)
	}
	keys, err := s.store.ListKeys(t.Context())
	if err != nil || len(keys) != 0 {
		t.Errorf("%d keys after a cancelled consent, %v", len(keys), err)
	}

	form.Set("redirect_uri", "https://evil.example/cb")
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/oauth/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.HandleConsent(rec, req)
	if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
		t.Errorf("cancel with an unknown address: %d to %q", rec.Code, rec.Header().Get("Location"))
	}
}
