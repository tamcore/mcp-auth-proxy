package oauthserver

import (
	"context"
	"html"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const (
	ourRepo  = `(owner="tamcore", repo="proxy")`
	readTool = "read"
)

func (e *ruleServer) saveConditions(isNew bool, conditions string, patterns ...string) {
	e.t.Helper()
	t := e.target(e.alice, sharedServer, "x")
	r := &store.ToolRule{ID: "r_1", UserID: e.alice.ID, AllKeys: true, CreatedAt: time.Now()}
	for _, p := range patterns {
		r.Patterns = append(r.Patterns, store.ToolPattern{Provider: t.Provider, Server: sharedServer, Pattern: p,
			Conditions: conditions})
	}
	e.saveReviewed(r, isNew)
}

func (e *ruleServer) saveReviewed(r *store.ToolRule, isNew bool) {
	e.t.Helper()
	if !isNew {
		rules, err := e.store.ListToolRules(e.t.Context(), r.UserID)
		if err != nil || len(rules) != 1 {
			e.t.Fatal(rules, err)
		}
		r.Revision = rules[0].Revision
	}
	if err := e.store.SaveToolRule(e.t.Context(), r, isNew); err != nil {
		e.t.Fatal(err)
	}
}

func newConditionServer(t *testing.T) *ruleServer {
	t.Helper()
	e := newRuleServer(t)
	text := map[string]any{"type": "string"}
	repo := toolselect.ReadSchema(map[string]any{"properties": map[string]any{"owner": text, "repo": text}})
	e.Offered = func(context.Context, *store.User, []upstream.Reachable) map[string][]toolselect.Tool {
		return map[string][]toolselect.Tool{sharedServer: {{Name: readTool, Schema: repo}, {Name: "search"}}}
	}
	return e
}

func TestConsentShowsConditions(t *testing.T) {
	e := newConditionServer(t)
	e.saveConditions(true, ourRepo, readTool, "write", "*")
	_, body := e.open()
	_, part, _ := strings.Cut(html.UnescapeString(body), `data-testid="consent-conditions"`)
	part, _, _ = strings.Cut(part, "</div>")
	for _, want := range []string{
		`>shared__*</code>, now <strong>and in the future</strong>: <code class="font-mono">shared__read</code> only with`,
		`shared__read</code>, <code class="font-mono">shared__write</code> only with`,
		"The server decides what a call affects.",
	} {
		if !strings.Contains(part, want) {
			t.Errorf("no %q in %s", want, part)
		}
	}
	if strings.Count(part, ourRepo) != 2 || strings.Contains(part, "search") || strings.Contains(body, noToolCalls) {
		t.Errorf("the page: %s", part)
	}
	e.saveConditions(false, `(owner="tamcore"`, "*")
	if code, body := e.open(); code != http.StatusOK || strings.Contains(body, ">shared__read<") {
		t.Errorf("damaged conditions: %d", code)
	}
}

// The names stay the same, only what the arguments are compared with changes.
func TestConsentIsBoundToTheConditions(t *testing.T) {
	e := newConditionServer(t)
	e.saveConditions(true, ourRepo, readTool)
	form := openConsent(t, e.Server, authorizeQuery("v"))
	for _, step := range []struct{ conditions, pattern string }{
		{`(owner="tamcore", repo="other")`, readTool},
		{`(owner="tamcore", repo~="other")`, readTool},
		{`(owner="tamcore")`, readTool},
		{`(owner="tamcore")`, "rea*"},
	} {
		e.saveConditions(false, step.conditions, step.pattern)
		rec := submitConsent(e.Server, form)
		if rec.Code != http.StatusConflict || !strings.Contains(html.UnescapeString(rec.Body.String()), step.conditions) {
			t.Fatalf("%v: %d", step, rec.Code)
		}
		wantKeys(t, e.Server, 0)
		form = hiddenFields(t, rec.Body.String())
	}
	if rec := submitConsent(e.Server, form); rec.Code != http.StatusFound {
		t.Errorf("the reviewed page: %d", rec.Code)
	}
}
