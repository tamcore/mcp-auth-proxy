package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// widenings give a saved rule for alice's first key more clients.
func widenings() map[string]func(url.Values) {
	return map[string]func(url.Values){
		"one more client": func(f url.Values) { f.Add(clientField, aliceTablet) },
		"all clients":     func(f url.Values) { f.Set(scopeField, scopeAll) },
	}
}

func (e *forgeUI) wantUnchanged(what string, want *store.ToolRule) {
	e.t.Helper()
	got := e.rules(testAlice)[0]
	if got.AllKeys != want.AllKeys || !slices.Equal(got.KeyIDs, want.KeyIDs) || !slices.Equal(got.Tools, want.Tools) ||
		!slices.Equal(got.Patterns, want.Patterns) {
		e.t.Errorf("%s: the rule changed: %+v", what, got)
	}
}

// swapMatch replaces a tool that github__list_* matches.
func swapMatch(e *forgeUI) {
	e.srv.RemoveTools(listPulls)
	e.add("list_x", false)
}

func addMatch(e *forgeUI) { e.add("list_secrets", false) }

func TestMoreClientsNeedAReviewOfWhatTheRuleHas(t *testing.T) {
	changes := map[string]struct {
		change  func(*forgeUI)
		message string
	}{
		"new match":     {addMatch, "that it matches changed"},
		"other match":   {swapMatch, "More clients cannot get"},
		"selected gone": {func(e *forgeUI) { e.srv.RemoveTools(listIssues) }, "does not offer github__list_issues"},
		"server away":   {func(e *forgeUI) { e.ts.Close() }, "Could not reach github."},
	}
	for wider, widen := range widenings() {
		for name, tc := range changes {
			what := wider + ", " + name
			e := newForgeUI(t)
			rule := e.saved(withFuture(e.previewed(forgeLists)))
			form := fields(e.page("?edit=" + rule.ID))
			widen(form)
			tc.change(e)
			code, page := e.save(form)
			if code != http.StatusBadRequest || !strings.Contains(page, tc.message) {
				t.Errorf("%s: %d, message shown %v", what, code, strings.Contains(page, tc.message))
			}
			e.wantUnchanged(what, rule)
			again := fields(page)
			if len(again[futureField]) != 1 || !slices.Contains(again[toolField], form[toolField][0]) {
				t.Errorf("%s: the form lost the selection: %v", what, again)
			}
		}
		e := newForgeUI(t)
		rule := e.saved(withFuture(e.previewed(forgeLists)))
		form := fields(e.page("?edit=" + rule.ID))
		widen(form)
		if got := e.saved(form); !got.AllKeys && len(got.KeyIDs) != 2 || len(got.Patterns) != 1 {
			t.Errorf("%s without a change: %+v", wider, got)
		}
	}
}

func TestUnavailableTargetsSurviveWithoutMoreClients(t *testing.T) {
	e := newForgeUI(t)
	form := withFuture(e.previewed(forgeLists))
	form.Add(clientField, aliceTablet)
	rule := e.saved(form)
	e.ts.Close()
	for name, tc := range map[string]struct {
		change  func(url.Values)
		clients int
	}{
		"renamed":        {func(f url.Values) { f.Set(nameField, "renamed") }, 2},
		"fewer clients":  {func(f url.Values) { f[clientField] = []string{aliceKey} }, 1},
		"the other only": {func(f url.Values) { f[clientField] = []string{aliceTablet} }, 1},
	} {
		rule.Revision = e.rules(testAlice)[0].Revision
		if err := e.st.SaveToolRule(t.Context(), rule, false); err != nil {
			t.Fatal(err)
		}
		edit := fields(e.page("?edit=" + rule.ID))
		tc.change(edit)
		got := e.saved(edit)
		if len(got.KeyIDs) != tc.clients || !slices.Equal(got.Tools, rule.Tools) ||
			!slices.Equal(got.Patterns, rule.Patterns) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// TestSecondPreviewDoesNotReviewTheFirstPattern changes the matches of a chosen
// pattern, and then the user asks for the matches of another text.
func TestSecondPreviewDoesNotReviewTheFirstPattern(t *testing.T) {
	const changed = "list_* or the tools that it matches changed."
	for name, tc := range map[string]struct {
		change func(*forgeUI)
		text   string
		code   int
	}{
		"one more, valid text":    {addMatch, "github__issue_*", http.StatusOK},
		"one more, invalid text":  {addMatch, "nowhere__*", http.StatusBadRequest},
		"same number, valid text": {swapMatch, "github__*", http.StatusOK},
		"same number, no text":    {swapMatch, "", http.StatusBadRequest},
		"same number, condition":  {swapMatch, "github__*(a)", http.StatusBadRequest},
	} {
		e := newForgeUI(t)
		form := withFuture(e.previewed(forgeLists))
		tc.change(e)
		for range 2 { // the warning stays until a review
			form.Set(newPatternField, tc.text)
			form.Set(previewField, "1")
			code, page := e.save(form)
			if code != tc.code || !strings.Contains(page, `data-testid="rule-warning"`) || !strings.Contains(page, changed) {
				t.Fatalf("%s: %d, warning shown %v", name, code, strings.Contains(page, changed))
			}
			form = fields(page)
		}
		form.Del(newPatternField)
		code, page := e.save(form)
		if code != http.StatusBadRequest || !strings.Contains(page, changed) || len(e.rules(testAlice)) != 0 {
			t.Fatalf("%s: saved without a review: %d", name, code)
		}
		if got := e.saved(fields(page)); len(got.Patterns) != 1 {
			t.Errorf("%s: after the review: %+v", name, got)
		}
	}
	// The same text again is a review of exactly this list.
	e := newForgeUI(t)
	form := withFuture(e.previewed(forgeLists))
	e.add("list_secrets", false)
	form.Set(newPatternField, forgeLists)
	_, page := e.save(form)
	if got := e.saved(fields(page)); len(got.Patterns) != 1 || len(got.Tools) != 3 {
		t.Errorf("after asking for the same pattern: %+v", got)
	}
}

func TestToolNeedsItsOwnCheckbox(t *testing.T) {
	e := newForgeUI(t)
	form := url.Values{nameField: {digest}, scopeField: {scopeSelected}, clientField: {aliceKey}}
	values := map[string]string{}
	for _, tag := range inputTag.FindAllString(e.page("?add=1"), -1) {
		if _, rest, ok := strings.Cut(tag, `name="tool" value="`); ok {
			value, _, _ := strings.Cut(rest, `"`)
			proof, tool, _ := strings.Cut(value, " ")
			if other, ok := values[proof]; ok {
				t.Errorf("%s and %s have the same proof", tool, other)
			}
			values[proof] = tool
			form[toolField] = []string{value}
			if got := e.saved(form); !strings.HasSuffix(toolNames(got), store.NamespaceSep+tool) || len(got.Tools) != 1 {
				t.Errorf("%s: saved %s", tool, toolNames(got))
			}
			r := e.rules(testAlice)[0]
			if err := e.st.DeleteToolRule(t.Context(), "u_"+testAlice, r.ID, r.Revision, r.Schedule); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(values) < 4 {
		t.Fatalf("the form has %v", values)
	}
	e.add("delete_repository", false)
	for proof := range values {
		form[toolField] = []string{proof + " delete_repository"}
		code, page := e.save(form)
		if code != http.StatusBadRequest || !strings.Contains(page, "changed after you opened the form") {
			t.Fatalf("a tool that no page showed: %d", code)
		}
	}
	form[toolField] = nil
	form.Set(newPatternField, "github__delete_repository")
	_, page := e.save(form)
	if got := e.saved(fields(page)); toolNames(got) != "github__delete_repository" {
		t.Errorf("from the new page: %+v", got)
	}
}

func TestOfferedAsksAllServersAtOnce(t *testing.T) {
	e := newForgeUI(t)
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })
	servers := []upstream.Reachable{
		{Name: "slow1", URL: slow.URL, Identity: "1"},
		{Name: "slow2", URL: slow.URL, Identity: "2"},
		{UpstreamConfig: e.cfg, Identity: e.cfg.Provider()},
	}
	alice, err := e.st.UserByName(t.Context(), testAlice)
	if err != nil {
		t.Fatal(err)
	}
	const limit = time.Second
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	begin := time.Now()
	got := e.ui.Offered(ctx, alice, servers)
	if took := time.Since(begin); took > 2*limit-limit/10 {
		t.Errorf("two slow servers took %v, the limit for all is %v", took, limit)
	}
	if len(got) != 1 || len(got[forge]) != 4 {
		t.Errorf("answers %v", got)
	}
}
