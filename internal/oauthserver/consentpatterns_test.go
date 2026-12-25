package oauthserver

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

func (e *ruleServer) savePattern(id string, u *store.User, server, pattern string, isNew bool) {
	e.t.Helper()
	t := e.target(u, server, "x")
	if err := e.store.SaveToolRule(e.t.Context(), &store.ToolRule{ID: id, UserID: u.ID, AllKeys: true,
		CreatedAt: time.Now(), Patterns: []store.ToolPattern{{Provider: t.Provider, Server: server, Pattern: pattern}},
	}, isNew); err != nil {
		e.t.Fatal(err)
	}
}

func TestConsentNamesPatternsForFutureTools(t *testing.T) {
	e := newRuleServer(t)
	e.savePattern("r_1", e.alice, "shared", "list_*", true)
	e.savePattern("r_2", e.bob, "shared", "bobs_*", true)
	names, answers := []string{"list_a", "write"}, true
	e.ToolNames = func(_ context.Context, u *store.User, s upstream.Reachable) ([]string, bool) {
		if u.ID != e.alice.ID || s.Name != "shared" {
			t.Errorf("asked %s for %s", s.Name, u.Username)
		}
		return names, answers
	}
	_, body := e.open()
	if !strings.Contains(body, ">shared__list_*</code>, now <code") || !strings.Contains(body, ">shared__list_a<") ||
		!strings.Contains(body, "and in the future") || strings.Contains(body, "shared__write") ||
		strings.Contains(body, "bobs_") || strings.Contains(body, noToolCalls) {
		t.Errorf("the page: %s", body)
	}
	form := openConsent(t, e.Server, authorizeQuery("v"))
	names = []string{"list_a", "list_b"} // covered by what the page says
	if rec := submitConsent(e.Server, form); rec.Code != http.StatusFound {
		t.Errorf("a new match: %d", rec.Code)
	}
	answers = false
	if _, body := e.open(); !strings.Contains(body, "the server did not say which tools match now") {
		t.Error("a missing answer is not shown")
	}
	e.ToolNames = nil
	if code, _ := e.open(); code != http.StatusOK {
		t.Errorf("without a way to ask: %d", code)
	}
}

// The tools of now can be the same while the scope is not.
func TestConsentSeesASelectionBecomeAPattern(t *testing.T) {
	e := newRuleServer(t)
	e.ToolNames = func(context.Context, *store.User, upstream.Reachable) ([]string, bool) {
		return []string{"read"}, true
	}
	e.rule("r_1", e.alice, true, e.target(e.alice, "shared", "read"))
	form := openConsent(t, e.Server, authorizeQuery("v"))
	for _, pattern := range []string{"re*", "*"} {
		e.savePattern("r_1", e.alice, "shared", pattern, false)
		rec := submitConsent(e.Server, form)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), ">shared__"+pattern+"<") {
			t.Fatalf("%s: %d", pattern, rec.Code)
		}
		wantKeys(t, e.Server, 0)
		form = hiddenFields(t, rec.Body.String())
	}
	if rec := submitConsent(e.Server, form); rec.Code != http.StatusFound {
		t.Errorf("the reviewed page: %d", rec.Code)
	}
}
