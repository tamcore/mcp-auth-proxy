package oauthserver

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

func (e *ruleServer) savePattern(id string, u *store.User, pattern string, isNew bool) {
	e.t.Helper()
	t := e.target(u, sharedServer, "x")
	if err := e.store.SaveToolRule(e.t.Context(), &store.ToolRule{ID: id, UserID: u.ID, AllKeys: true,
		CreatedAt: time.Now(), Patterns: []store.ToolPattern{{Provider: t.Provider, Server: sharedServer, Pattern: pattern}},
	}, isNew); err != nil {
		e.t.Fatal(err)
	}
}

func TestConsentNamesPatternsForFutureTools(t *testing.T) {
	e := newRuleServer(t)
	e.savePattern("r_1", e.alice, "list_*", true)
	e.savePattern("r_2", e.bob, "bobs_*", true)
	e.savePattern("r_3", e.alice, "*_b", true)
	answer, asked := map[string][]toolselect.Tool{sharedServer: {{Name: "list_a"}, {Name: "write"}}}, 0
	e.Offered = func(_ context.Context, u *store.User,
		servers []upstream.Reachable) map[string][]toolselect.Tool {
		if asked++; u.ID != e.alice.ID || len(servers) != 1 || servers[0].Name != sharedServer {
			t.Errorf("asked %+v for %s", servers, u.Username)
		}
		return answer
	}
	_, body := e.open()
	if asked != 1 || !strings.Contains(body, ">shared__list_*</code>, now <code") ||
		!strings.Contains(body, ">shared__list_a<") ||
		!strings.Contains(body, "and in the future") || strings.Contains(body, "shared__write") ||
		strings.Contains(body, "bobs_") || strings.Contains(body, noToolCalls) {
		t.Errorf("the page: %s", body)
	}
	form := openConsent(t, e.Server, authorizeQuery("v"))
	// covered by what the page says
	answer = map[string][]toolselect.Tool{sharedServer: {{Name: "list_a"}, {Name: "list_b"}}}
	if rec := submitConsent(e.Server, form); rec.Code != http.StatusFound {
		t.Errorf("a new match: %d", rec.Code)
	}
	answer = nil
	if _, body := e.open(); !strings.Contains(body, "the server did not say which tools match now") {
		t.Error("a missing answer is not shown")
	}
	e.Offered = nil
	if code, _ := e.open(); code != http.StatusOK {
		t.Errorf("without a way to ask: %d", code)
	}
}

// The tools of now can be the same while the scope is not.
func TestConsentSeesASelectionBecomeAPattern(t *testing.T) {
	e := newRuleServer(t)
	e.Offered = func(context.Context, *store.User, []upstream.Reachable) map[string][]toolselect.Tool {
		return map[string][]toolselect.Tool{sharedServer: {{Name: readTool}}}
	}
	e.rule("r_1", e.alice, true, e.target(e.alice, sharedServer, readTool))
	form := openConsent(t, e.Server, authorizeQuery("v"))
	for _, pattern := range []string{"re*", "*"} {
		e.savePattern("r_1", e.alice, pattern, false)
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
