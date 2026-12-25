package oauthserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	testDay       = 24 * time.Hour
	testRetention = 30 * testDay
)

func exchange(t *testing.T, s *Server, code string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenForm(code, testVerifier).Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.HandleToken(rec, req)
	var answer struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil || answer.AccessToken == "" {
		t.Fatalf("token: %d %s %v", rec.Code, rec.Body, err)
	}
	return answer.AccessToken
}

func cleanUp(t *testing.T, s *Server) {
	t.Helper()
	if err := s.store.RemoveExpired(t.Context(), s.now(), s.now().Add(-testRetention),
		s.cfg.OAuth.AuthorizeCodeTTL); err != nil {
		t.Fatal(err)
	}
}

// wantUsable checks that the token still leads to a key that is not revoked.
func wantUsable(t *testing.T, s *Server, token string) *store.Key {
	t.Helper()
	at, err := s.store.AccessTokenByHash(t.Context(), store.HashSecret(token), s.now())
	if err != nil {
		t.Fatalf("a valid token is gone: %v", err)
	}
	key, err := s.store.KeyByID(t.Context(), at.KeyID)
	if err != nil || key.Revoked() {
		t.Fatalf("the key of a valid token: %+v, %v", key, err)
	}
	return key
}

func activeKeys(t *testing.T, s *Server) (active, all int) {
	t.Helper()
	keys, err := s.store.ListKeys(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if !k.Revoked() {
			active++
		}
	}
	return active, len(keys)
}

func TestAYearOfDailyConsentsLeavesFewKeys(t *testing.T) {
	s := newTestServer(t)
	now := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	const days = 365
	deadlines := make([]time.Time, 0, days)
	for day := range days {
		code := consentAndGetCode(t, s, testVerifier)
		now = now.Add(s.cfg.OAuth.AuthorizeCodeTTL - time.Second)
		cleanUp(t, s) // a code that is not exchanged yet keeps its key
		token := exchange(t, s, code)
		key := wantUsable(t, s, token)
		if err := s.store.MarkKeyUsed(t.Context(), key.ID, now); err != nil {
			t.Fatal(err)
		}
		ch := &store.Challenge{ID: fmt.Sprintf("c_%d", day), KeyID: key.ID, OTPHash: "h", ToolName: "t",
			Status: store.ChallengePending, CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
		if err := s.store.CreateChallenge(t.Context(), ch); err != nil {
			t.Fatal(err)
		}
		deadlines = append(deadlines, ch.ExpiresAt)
		now = now.Add(s.cfg.OAuth.TokenTTL - time.Second)
		cleanUp(t, s)
		wantUsable(t, s, token)
		now = now.Add(time.Second)
	}
	if active, all := activeKeys(t, s); active > 2 || all > 32 {
		t.Errorf("%d active keys of %d after a year, want at most 2 of 32", active, all)
	}
	since := now.Add(-testRetention)
	want := len(deadlines) - slices.IndexFunc(deadlines, func(at time.Time) bool { return !at.Before(since) })
	stats, err := s.store.ActivityStats(t.Context(), now, since)
	if err != nil || stats.Total.Expired != want {
		t.Errorf("%d requests counted, want the %d of the last 30 days, %v", stats.Total.Expired, want, err)
	}
	now = now.Add(testRetention + 2*testDay)
	cleanUp(t, s)
	if _, all := activeKeys(t, s); all != 0 {
		t.Errorf("%d keys left long after the last use", all)
	}
}

func TestKeyWithoutTokenIsRevokedAfterTheCodeExpired(t *testing.T) {
	s := newTestServer(t)
	s.cfg.OAuth.AuthorizeCodeTTL = 48 * time.Hour
	now := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	consentAndGetCode(t, s, testVerifier)
	now = now.Add(48 * time.Hour)
	cleanUp(t, s)
	if active, _ := activeKeys(t, s); active != 1 {
		t.Fatal("the key was revoked while its code could still be in use")
	}
	now = now.Add(2 * time.Hour)
	cleanUp(t, s)
	if active, all := activeKeys(t, s); active != 0 || all != 1 {
		t.Errorf("%d of %d keys active after the code expired without a token", active, all)
	}
}

// TestLongestCodeLifetimeKeepsTheKey loads the longest accepted lifetime: the
// sum of it and any margin does not fit into a duration.
func TestLongestCodeLifetimeKeepsTheKey(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(file, []byte("base_url: https://proxy.example\nusers: [alice]\n"+
		"oauth: {authorize_code_ttl: 2562047h47m16s}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t)
	s.cfg.OAuth.AuthorizeCodeTTL = cfg.OAuth.AuthorizeCodeTTL
	now := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	code := consentAndGetCode(t, s, testVerifier)
	for range 3 {
		cleanUp(t, s)
		now = now.Add(testDay)
	}
	wantUsable(t, s, exchange(t, s, code))
	cleanUp(t, s)
	if active, all := activeKeys(t, s); active != 1 || all != 1 {
		t.Errorf("%d of %d keys active, want the one with a token", active, all)
	}
}
