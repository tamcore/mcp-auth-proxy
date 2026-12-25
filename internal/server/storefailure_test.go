package server

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func (s *Server) renameTable(t *testing.T, from, to string) {
	t.Helper()
	if _, err := s.webuiStore().DB().ExecContext(t.Context(), "ALTER TABLE "+from+" RENAME TO "+to); err != nil {
		t.Fatal(err)
	}
}

func mcpStatus(t *testing.T, s *Server, token string) int {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code == http.StatusServiceUnavailable && rec.Header().Get("WWW-Authenticate") != "" {
		t.Error("a temporary error asks for a new login")
	}
	return rec.Code
}

func TestStoreFailureIsNotAnUnknownKey(t *testing.T) {
	var logs bytes.Buffer
	s := newTestSrvLogged(t, slog.New(slog.NewJSONHandler(&logs, nil)))
	const unknown = "mak_unknown"
	if code := mcpStatus(t, s, unknown); code != http.StatusUnauthorized {
		t.Fatalf("an unknown key: status %d", code)
	}
	s.renameTable(t, "keys", "keys_off")
	if code := mcpStatus(t, s, unknown); code != http.StatusServiceUnavailable {
		t.Errorf("a failing store: status %d, want 503", code)
	}
	if log := logs.String(); !strings.Contains(log, "resolve credential") || strings.Contains(log, unknown) {
		t.Error("the log lacks the failure or has the key")
	}
}

func TestStoreFailureIsNotAnExpiredRequest(t *testing.T) {
	for name, link := range map[string]func(s *Server, id string) string{
		"approve": func(s *Server, id string) string { return s.gate.ApproveURL(id) },
		"deny":    func(s *Server, id string) string { return s.gate.DenyURL(id) },
	} {
		var logs bytes.Buffer
		s := newTestSrvLogged(t, slog.New(slog.NewJSONHandler(&logs, nil)))
		ts := httptest.NewServer(s.Handler())
		t.Cleanup(ts.Close)
		id := openRequests(t, s)[shortKey].ID
		s.renameTable(t, "challenges", "challenges_off")
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			logs.Reset()
			code, body := send(t, ts, method, link(s, id))
			if code != http.StatusInternalServerError || !strings.Contains(body, "Open the link again") {
				t.Errorf("%s %s with a failing store: status %d", method, name, code)
			}
			if !strings.Contains(logs.String(), "decide request") {
				t.Errorf("%s %s: the cause is not in the log", method, name)
			}
		}
		s.renameTable(t, "challenges_off", "challenges")
		if _, err := s.store.SessionFor(t.Context(), shortKey, store.Scope{Server: echoName}, time.Now()); err == nil {
			t.Errorf("%s: the key has a session after a failure", name)
		}
		if code, _ := send(t, ts, http.MethodPost, link(s, id)); code != http.StatusOK {
			t.Errorf("%s with the same link after the repair: status %d", name, code)
		}
	}
}
