package webui

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	forge                 = "github"
	listIssues, listPulls = "list_issues", "list_pull_requests"
	issueRead, issueWrite = "issue_read", "issue_write"
	noServer              = "exact name of one of your servers"
	forgeLists            = forge + store.NamespaceSep + "list_*"
)

// forgeUI is a ruleUI with the server github, whose tools can change.
type forgeUI struct {
	*ruleUI
	srv *mcp.Server
	ts  *httptest.Server
	cfg config.UpstreamConfig
}

func newForgeUI(t *testing.T) *forgeUI {
	t.Helper()
	e := &forgeUI{ruleUI: newRuleUI(t), srv: mcp.NewServer(&mcp.Implementation{Name: forge, Version: "1"}, nil)}
	for _, name := range []string{listIssues, listPulls, issueRead, issueWrite} {
		e.add(name, name != issueWrite)
	}
	e.ts = httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return e.srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(e.ts.Close)
	e.cfg = identified(config.UpstreamConfig{Name: forge, URL: e.ts.URL})
	e.ui.cfg.Upstreams = append(slices.Clone(e.ui.cfg.Upstreams), e.cfg)
	return e
}

func (e *forgeUI) add(name string, readOnly bool) {
	mcp.AddTool(e.srv, &mcp.Tool{Name: name, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: readOnly}},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{}, nil, nil
		})
}

var inputTag = regexp.MustCompile(`<input[^>]*>`)

// fields returns what a browser submits for the open form on a page, without
// its buttons.
func fields(page string) url.Values {
	attribute := func(tag, name string) string {
		_, rest, _ := strings.Cut(tag, " "+name+`="`)
		value, _, _ := strings.Cut(rest, `"`)
		return html.UnescapeString(value)
	}
	_, form, _ := strings.Cut(page, "data-rule-form")
	out := url.Values{}
	for _, tag := range inputTag.FindAllString(form, -1) {
		kind, name := attribute(tag, "type"), attribute(tag, "name")
		if name == "" || (kind == "checkbox" || kind == "radio") && !strings.Contains(tag, " checked") {
			continue
		}
		out.Add(name, attribute(tag, "value"))
	}
	return out
}

// preview asks for the matches of text on a new form for alice's first key.
func (e *forgeUI) preview(text string) (int, string) {
	e.t.Helper()
	return e.save(url.Values{nameField: {digest}, scopeField: {scopeSelected}, clientField: {aliceKey},
		newPatternField: {text}, previewField: {"1"}})
}

// previewed returns the form after a successful preview.
func (e *forgeUI) previewed(text string) url.Values {
	e.t.Helper()
	code, page := e.preview(text)
	if code != http.StatusOK || len(e.rules(testAlice)) != 0 {
		e.t.Fatalf("preview of %s: %d, %d rules", text, code, len(e.rules(testAlice)))
	}
	return fields(page)
}

// withFuture ticks the box for future tools of every pattern on the form.
func withFuture(form url.Values) url.Values {
	form[futureField] = form[patternField]
	return form
}

func (e *forgeUI) saved(form url.Values) *store.ToolRule {
	e.t.Helper()
	if code, page := e.save(form); code != http.StatusSeeOther {
		e.t.Fatalf("save: %d %s", code, page)
	}
	return e.rules(testAlice)[0]
}

func toolNames(r *store.ToolRule) string { return strings.Join(fullNames(r.Tools), " ") }

func TestPatternSelectsTheToolsOfNow(t *testing.T) {
	e := newForgeUI(t)
	_, page := e.preview(forgeLists)
	if !strings.Contains(page, "matches 2 tools now</summary>") || len(fields(page)[futureField]) != 0 {
		t.Errorf("the preview: %s", page)
	}
	if _, all := e.preview("github_*"); !strings.Contains(all, ">github__*</code> matches 4 tools now, 1 not read-only<") {
		t.Errorf("the canonical form and the writing tools are not shown: %s", all)
	}
	form := fields(page)
	rule := e.saved(form)
	if toolNames(rule) != "github__list_issues github__list_pull_requests" || len(rule.Patterns) != 0 {
		t.Fatalf("saved %+v", rule)
	}
	e.add("list_releases", true)
	if got := toolNames(e.rules(testAlice)[0]); strings.Contains(got, "releases") {
		t.Errorf("a new tool joined the rule: %s", got)
	}
	// An unrelated edit does not add it either.
	again := fields(e.page("?edit=" + rule.ID))
	again.Set(nameField, "renamed")
	if got := e.saved(again); toolNames(got) != toolNames(rule) || got.Name != "renamed" {
		t.Errorf("after an edit: %+v", got)
	}
}

func TestPatternForFutureToolsIsAnExtraChoice(t *testing.T) {
	e := newForgeUI(t)
	rule := e.saved(withFuture(e.previewed(forgeLists)))
	want := store.ToolPattern{Provider: e.cfg.Provider(), Server: forge, Pattern: "list_*"}
	if !slices.Equal(rule.Patterns, []store.ToolPattern{want}) {
		t.Fatalf("saved %+v", rule)
	}
	list := e.page("")
	if !strings.Contains(list, ">"+forgeLists+"<") || !strings.Contains(list, `data-testid="rule-future"`) {
		t.Error("the list does not show that future tools are included")
	}
	if !strings.Contains(portalBody(t, e.ruleUI.ts, e.alice), "except for tools on the") {
		if err := e.st.UpdateKeyUpstreams(t.Context(), aliceKey, "u_"+testAlice, []string{forge}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(portalBody(t, e.ruleUI.ts, e.alice), "except for tools on the") {
			t.Error("the portal does not mark the key")
		}
	}

	e.add("list_releases", true)
	edit := fields(e.page("?edit=" + rule.ID))
	if len(edit[futureField]) != 1 || len(edit[toolField]) != 2 {
		t.Fatalf("the form shows %v", edit)
	}
	e.ts.Close() // an unrelated edit works also while the server is away
	edit.Set(nameField, "renamed")
	if got := e.saved(edit); !slices.Equal(got.Patterns, rule.Patterns) || len(got.Tools) != 2 {
		t.Errorf("after an edit without the server: %+v", got)
	}
	edit = fields(e.page("?edit=" + rule.ID))
	edit.Del(futureField)
	if got := e.saved(edit); len(got.Patterns) != 0 || len(got.Tools) != 2 {
		t.Errorf("without the choice: %+v", got)
	}
}

func TestPreviewRefusesWhatItCannotResolve(t *testing.T) {
	e := newForgeUI(t)
	for text, message := range map[string]string{
		"":                               "Enter a pattern",
		"*":                              noServer,
		"gitlab__*":                      noServer,
		"git*__list_issues":              noServer,
		`github__*(owner="tamcore")`:     "no field owner",
		`github__*(owner=tamcore)`:       "double quotes",
		"github__nothing_*":              "matches no tool",
		"github__LIST_*":                 "matches no tool",
		"github__list_* github__issue_*": "no spaces",
	} {
		code, page := e.preview(text)
		if code != http.StatusBadRequest || !strings.Contains(strings.ToLower(page), strings.ToLower(message)) ||
			len(fields(page)[toolField]) != 0 || len(fields(page)[clientField]) != 1 {
			t.Errorf("%q: %d, message shown %v, form %v", text, code, strings.Contains(page, message), fields(page))
		}
	}
	form := e.previewed("github__issue_read") // one exact tool is no pattern
	if len(form[patternField]) != 0 || len(form[toolField]) != 1 {
		t.Errorf("an exact name: %v", form)
	}
	form.Set(newPatternField, forgeLists) // without the button, the text is not lost and nothing is saved
	if code, page := e.save(form); code != http.StatusOK || len(fields(page)[toolField]) != 3 {
		t.Errorf("save with a new pattern: %d, %v", code, fields(page))
	}
	e.ts.Close()
	code, page := e.preview(forgeLists)
	if code != http.StatusBadRequest || !strings.Contains(page, "Could not reach github.") {
		t.Errorf("a server that is away: %d", code)
	}
	if n := len(e.rules(testAlice)); n != 0 {
		t.Errorf("%d rules saved", n)
	}
}

func TestStalePreviewSavesNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		change  func(*forgeUI, url.Values)
		message string
	}{
		"one more match": {func(e *forgeUI, _ url.Values) { e.add("list_releases", false) }, "it matches changed"},
		"no match left": {func(e *forgeUI, f url.Values) {
			e.srv.RemoveTools(listIssues, listPulls)
			f.Del(toolField)
		}, "matches no tool now"},
		"selected tool gone": {func(e *forgeUI, f url.Values) {
			e.srv.RemoveTools(listIssues)
			f.Del(futureField)
		}, "does not offer github__list_issues"},
		"server away": {func(e *forgeUI, _ url.Values) { e.ts.Close() }, "Could not reach github."},
		"other server": {func(e *forgeUI, _ url.Values) {
			changed := e.cfg
			changed.Headers = map[string]string{"Authorization": "changed"}
			ups := slices.Clone(e.ui.cfg.Upstreams)
			ups[1] = identified(changed)
			e.ui.cfg.Upstreams = ups
		}, "changed after you opened the form"},
		"wider pattern": {func(_ *forgeUI, f url.Values) {
			f.Set(futureField, strings.TrimSuffix(f.Get(futureField), "list_*")+"*")
		}, "or the tools that it matches changed"},
		"no pattern": {func(_ *forgeUI, f url.Values) { f.Set(futureField, "github__*") }, "server of a pattern changed"},
	} {
		e := newForgeUI(t)
		form := withFuture(e.previewed(forgeLists))
		tc.change(e, form)
		code, page := e.save(form)
		if code != http.StatusBadRequest || !strings.Contains(page, tc.message) {
			t.Errorf("%s: %d, message shown %v", name, code, strings.Contains(page, tc.message))
		}
		if n := len(e.rules(testAlice)); n != 0 {
			t.Errorf("%s: %d rules saved", name, n)
		}
		if name != "one more match" {
			continue
		}
		if got := e.saved(fields(page)); len(got.Patterns) != 1 { // the new list was shown
			t.Errorf("after the review: %+v", got)
		}
	}
}

func TestRefusedEditKeepsTheSavedRule(t *testing.T) {
	e := newForgeUI(t)
	rule := e.saved(withFuture(e.previewed(forgeLists)))
	form := fields(e.page("?edit=" + rule.ID))
	form.Set(newPatternField, "github__*")
	_, page := e.save(form)
	wider := withFuture(fields(page))
	if len(wider[patternField]) != 2 {
		t.Fatalf("patterns on the form: %v", wider[patternField])
	}
	e.add("delete_repository", false)
	if code, _ := e.save(wider); code != http.StatusBadRequest {
		t.Errorf("a stale edit: %d", code)
	}
	if got := e.rules(testAlice)[0]; !slices.Equal(got.Patterns, rule.Patterns) || !slices.Equal(got.Tools, rule.Tools) {
		t.Errorf("the rule changed: %+v", got)
	}
	bob := e.cookie(testBob)
	stolen := fields(page)
	stolen[clientField], stolen["id"] = []string{bobKey}, []string{rule.ID}
	if code, _ := postForm(t, e.ruleUI.ts, bob, whitelistPath, stolen); code != http.StatusNotFound {
		t.Errorf("bob edits alice's rule: %d", code)
	}
}

func TestPatternOfAnotherServerIsMarked(t *testing.T) {
	e := newForgeUI(t)
	rule := e.saved(withFuture(e.previewed(forgeLists)))
	own := &store.UserUpstream{ID: "us_forge", UserID: "u_" + testAlice, Name: forge, URL: e.ts.URL, CreatedAt: time.Now()}
	if err := e.st.CreateUserUpstream(t.Context(), own); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(e.page(""), `data-testid="rule-stale"`) {
		t.Error("the list does not mark the pattern")
	}
	page := e.page("?edit=" + rule.ID)
	if !strings.Contains(page, "The pattern allows nothing.") {
		t.Error("the form does not say that the pattern allows nothing")
	}
	if got := e.saved(fields(page)); !slices.Equal(got.Patterns, rule.Patterns) {
		t.Errorf("an unrelated edit changed the pattern: %+v", got)
	}
}

// Two patterns can match the same tools now and other ones later.
func TestReviewIsForThePatternNotOnlyItsMatches(t *testing.T) {
	e := newForgeUI(t)
	e.srv.RemoveTools(issueRead, issueWrite)
	const all = forge + store.NamespaceSep + "*"
	rule := e.saved(withFuture(e.previewed(forgeLists)))
	edit := fields(e.page("?edit=" + rule.ID))
	reviewed := edit.Get(futureField)
	edit.Set(newPatternField, all)
	_, page := e.save(edit)
	values := fields(page)[patternField]
	if len(values) != 2 || !strings.Contains(page, all+"</code> matches 2 tools now") {
		t.Fatalf("the form has %q", values)
	}
	part := func(value string, i int) string { return strings.SplitN(value, " ", 3)[i] }
	if part(values[0], 1) == part(values[1], 1) {
		t.Error("both patterns have the same proof of a review")
	}
	for name, forged := range map[string]string{
		"pattern replaced":       strings.TrimSuffix(reviewed, "list_*") + "*",
		"proof of the other one": part(values[1], 0) + " " + part(reviewed, 1) + " *",
	} {
		form := fields(e.page("?edit=" + rule.ID))
		form.Set(futureField, forged)
		code, body := e.save(form)
		if code != http.StatusBadRequest || !strings.Contains(body, "it matches changed") {
			t.Errorf("%s: %d", name, code)
		}
		if got := e.rules(testAlice)[0]; !slices.Equal(got.Patterns, rule.Patterns) || !slices.Equal(got.Tools, rule.Tools) {
			t.Fatalf("%s: the rule changed: %+v", name, got)
		}
	}
	if got := e.saved(withFuture(fields(page))); len(got.Patterns) != 2 {
		t.Errorf("the reviewed pattern was not saved: %+v", got)
	}
}

func TestFormMarksToolsThatAPatternAllows(t *testing.T) {
	e := newForgeUI(t)
	rule := e.saved(withFuture(e.previewed(forgeLists)))
	mark := regexp.MustCompile(`data-rule-covered>allowed by ` + regexp.QuoteMeta(forgeLists) + `<`)
	form := fields(e.page("?edit=" + rule.ID))
	form.Del(toolField)
	e.saved(form)
	page := e.page("?edit=" + rule.ID)
	if n := len(mark.FindAllString(page, -1)); n != 2 || len(fields(page)[toolField]) != 0 {
		t.Errorf("%d tools are marked, %v are ticked", n, fields(page)[toolField])
	}
	if !strings.Contains(page, "To take that access away, clear this choice") {
		t.Error("the form does not say how to take the access away")
	}
}
