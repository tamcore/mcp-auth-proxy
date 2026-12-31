package oauthserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestPortalClientDiscoveryAndConsent(t *testing.T) {
	ctx, s := t.Context(), newTestServer(t)
	s.cfg.OAuth.Clients = nil
	if err := s.store.PruneOAuthClients(ctx, []string{}, s.now()); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterDiscovery(mux)
	check := func(want int) {
		t.Helper()
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, serverMetaPath, nil))
		if rec.Code != want || (s.ResourceMetadataURL(ctx) == "") != (want == http.StatusNotFound) {
			t.Fatalf("discovery: %d %q", rec.Code, s.ResourceMetadataURL(ctx))
		}
	}
	check(http.StatusNotFound)
	c := &store.OAuthClient{ClientID: testClientID, Name: "CLI", RedirectURIs: []string{testRedirect}, CreatedAt: s.now()}
	if err := s.store.CreatePortalClient(ctx, c, "first"); err != nil {
		t.Fatal(err)
	}
	check(http.StatusOK)
	if _, err := New(ctx, s.store, s.cfg, s.pages, nil); err != nil {
		t.Fatal(err)
	}
	form := openConsent(t, s, authorizeQuery(testVerifier))
	code := consentAndGetCode(t, s, testVerifier)
	saved, err := s.store.OAuthClientByID(ctx, c.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.store.DeletePortalClient(ctx, c.ClientID, saved.PortalRevision, s.now()); err != nil {
		t.Fatal(err)
	}
	check(http.StatusNotFound)
	if err := s.store.CreatePortalClient(ctx, c, "second"); err != nil {
		t.Fatal(err)
	}
	if rec := submitConsent(s, form); rec.Code != http.StatusConflict {
		t.Fatalf("old consent: %d", rec.Code)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenForm(code, testVerifier).Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.HandleToken(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_grant") {
		t.Fatalf("old code: %d", rec.Code)
	}
}

func TestStartupRejectsConfigCollisionWithPortalClient(t *testing.T) {
	ctx, s := t.Context(), newTestServer(t)
	if err := s.store.PruneOAuthClients(ctx, []string{}, s.now()); err != nil {
		t.Fatal(err)
	}
	c := &store.OAuthClient{ClientID: testClientID, Name: "Portal app",
		RedirectURIs: []string{testRedirect}, CreatedAt: s.now()}
	if err := s.store.CreatePortalClient(ctx, c, "original"); err != nil {
		t.Fatal(err)
	}
	before, err := s.store.OAuthClientByID(ctx, c.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = New(ctx, s.store, s.cfg, s.pages, nil)
	if err == nil || !strings.Contains(err.Error(), "managed in the portal") {
		t.Fatalf("expected a portal registration conflict, got %v", err)
	}
	saved, err := s.store.OAuthClientByID(ctx, c.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Name != c.Name || saved.PortalRevision != before.PortalRevision {
		t.Fatal("startup changed the portal registration")
	}
}
