package oauthserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// A new key falls under the account's rules for all clients, so the page must
// not say that no call is authorized.
func TestConsentNamesToolsThatRulesForAllClientsAllow(t *testing.T) {
	s := newTestServer(t)
	alice, bob, login := withAccounts(t, s)
	rule := func(id string, u *store.User, all bool, server, tool string) {
		t.Helper()
		if err := s.store.SaveToolRule(t.Context(), &store.ToolRule{ID: id, UserID: u.ID, AllKeys: all,
			Tools:     []store.ToolTarget{{Provider: "config:1", Server: server, Tool: tool}},
			CreatedAt: time.Now()}, true); err != nil {
			t.Fatal(err)
		}
	}
	open := func() (int, string) {
		rec := httptest.NewRecorder()
		s.HandleAuthorize(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authorizeQuery("v").Encode(), nil))
		return rec.Code, rec.Body.String()
	}
	rule("r_1", alice, true, "for-alice", "read")
	rule("r_2", alice, false, "for-alice", "write") // for selected keys, so not for a new one
	rule("r_3", alice, true, "not-given", "read")
	if _, body := open(); !strings.Contains(body, ">for-alice__read<") || strings.Contains(body, "for-alice__write") ||
		strings.Contains(body, "not-given") || strings.Contains(body, "It does not authorize tool calls.") {
		t.Errorf("alice's page: %s", body)
	}
	login(bob)
	_, body := open()
	if !strings.Contains(body, "It does not authorize tool calls.") || strings.Contains(body, "__read") {
		t.Errorf("bob's page: %s", body)
	}
	if _, err := s.store.DB().ExecContext(t.Context(), `ALTER TABLE tool_rules RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	if code, _ := open(); code != http.StatusInternalServerError {
		t.Errorf("with a store failure: %d", code)
	}
}
