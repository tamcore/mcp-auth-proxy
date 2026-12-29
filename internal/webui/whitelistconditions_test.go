package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	pullRead, reviewWrite = "pull_request_read", "pull_request_review_write"
	ourRepo               = `(owner="tamcore", repo="mcp-auth-proxy")`
	ourArgs               = `{"owner":"tamcore","repo":"mcp-auth-proxy"}`
	noCodeNeeded          = "Match: no code needed"
	usualApproval         = "No match: this rule does not allow the call"
	repoFields            = `"owner":{"type":"string"},"repo":{"type":"string"}`
	repoRequired          = `{"type":"object","required":["owner","repo"],"properties":{` + repoFields
)

func (e *forgeUI) offer(name string, readOnly bool, schema string) {
	e.srv.AddTool(&mcp.Tool{Name: name, InputSchema: json.RawMessage(schema),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: readOnly}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
}

// newRepoUI is a forgeUI whose tools have the fields of real ones: always,
// sometimes or never a repository.
func newRepoUI(t *testing.T) *forgeUI {
	t.Helper()
	e := newForgeUI(t)
	e.srv.RemoveTools(listIssues, listPulls, issueRead, issueWrite)
	e.offer(pullRead, true, repoRequired+`,"method":{"type":"string","enum":["get","get_diff"]}}}`)
	e.offer(reviewWrite, false, repoRequired+`,"threadId":{"type":"string"},
		"method":{"type":"string","enum":["create","submit_pending","resolve_thread","unresolve_thread"]}}}`)
	e.offer("list_issue_types", true, `{"type":"object","required":["owner"],"properties":{`+repoFields+`}}`)
	e.offer("search_issues", true, `{"type":"object","properties":{"query":{"type":"string"},`+repoFields+`}}`)
	e.offer("search_code", true, `{"type":"object","required":["query"],"properties":{"query":{"type":"string"}}}`)
	return e
}

func selectors(r *store.ToolRule) string {
	names := make([]string, len(r.Patterns))
	for i, p := range r.Patterns {
		names[i] = p.FullName()
	}
	slices.Sort(names)
	return strings.Join(names, "\n")
}

func section(t *testing.T, page, from, to string) string {
	t.Helper()
	_, rest, ok := strings.Cut(page, from)
	if !ok {
		t.Fatalf("the page has no %q", from)
	}
	out, _, _ := strings.Cut(rest, to)
	return html.UnescapeString(out)
}

func TestConditionsPreviewSortsTheTools(t *testing.T) {
	e := newRepoUI(t)
	_, page := e.preview("github__*" + ourRepo)
	counts := section(t, page, `data-testid="field-counts"`, "</dl>")
	for _, want := range []string{"Fields required</dt><dd class=\"text-base font-semibold\">2<",
		"At least one optional</dt><dd class=\"text-base font-semibold\">2<",
		"Not possible</dt><dd class=\"text-base font-semibold\">1<"} {
		if !strings.Contains(counts, want) {
			t.Errorf("no %q in %s", want, counts)
		}
	}
	out := section(t, page, `aria-label="Tools that are left out"`, "</ul>")
	if !strings.Contains(out, "search_code") || !strings.Contains(out, "it has no field owner") {
		t.Errorf("left out: %s", out)
	}
	for _, want := range []string{"Optional: owner, repo. A call that leaves one out", "Optional: repo. A call",
		"Not compared: method, threadId", "A match does not prove what a call affects."} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not say %q", want)
		}
	}
	form := fields(page)
	if len(form[toolField]) != 0 || len(form[futureField]) != 4 || len(form[patternField]) != 1 {
		t.Fatalf("the form selects %v", form)
	}
	rule := e.saved(form)
	want := "github__list_issue_types" + ourRepo + "\ngithub__pull_request_read" + ourRepo +
		"\ngithub__pull_request_review_write" + ourRepo + "\ngithub__search_issues" + ourRepo
	if selectors(rule) != want || len(rule.Tools) != 0 {
		t.Errorf("saved %s and %v", selectors(rule), rule.Tools)
	}
	e.offer("list_forks", true, repoRequired+"}}")
	if got := selectors(e.rules(testAlice)[0]); got != want {
		t.Errorf("a new tool joined: %s", got)
	}
}

func TestConditionsForFutureToolsAreEditedAsTheyAre(t *testing.T) {
	e := newRepoUI(t)
	var logs bytes.Buffer
	e.ui.logger = slog.New(slog.NewTextHandler(&logs, nil))
	form := e.previewed(`github__pull_*(repo~="mcp-*",owner="tamcore")`)
	form[futureField] = append(form[futureField], form[patternField]...)
	rule := e.saved(form)
	const wild = `github__pull_*(owner="tamcore", repo~="mcp-*")`
	if !strings.Contains(selectors(rule), wild) || len(rule.Patterns) != 3 {
		t.Fatalf("saved %s", selectors(rule))
	}
	list := e.page("")
	if got := section(t, list, `data-testid="rule-conditions"`, "</div>"); !strings.Contains(got, "github__pull_*<") ||
		!strings.Contains(got, "and future tools") || !strings.Contains(got, `(owner="tamcore", repo~="mcp-*")`) {
		t.Errorf("the list: %s", got)
	}
	before := selectors(rule)
	page := e.page("?edit=" + rule.ID)
	edit := fields(page)
	edit.Set(nameField, "renamed")
	edit.Set(newPatternField, "github__search_issues") // one more, with any arguments
	_, page = e.save(edit)
	edit = fields(page)
	if got := e.saved(edit); selectors(got) != before || toolNames(got) != "github__search_issues" {
		t.Errorf("after an edit: %s, %s", selectors(got), toolNames(got))
	}
	edit = fields(e.page("?edit=" + rule.ID))
	e.ts.Close()
	if got := e.saved(edit); selectors(got) != before {
		t.Errorf("after an edit while the server is away: %s", selectors(got))
	}
	if !strings.Contains(logs.String(), "github__pull_*(owner, repo)") || strings.Contains(logs.String(), "tamcore") {
		t.Error("the log has the text of a condition")
	}
}

func TestConditionsAreReviewedAgainWhenTheToolsChange(t *testing.T) {
	e := newRepoUI(t)
	form := e.previewed("github__pull_*" + ourRepo)
	form[futureField] = append(form[futureField], form[patternField]...)
	e.offer("pull_request_merge", false, repoRequired+"}}")
	code, page := e.save(form)
	if code != http.StatusBadRequest || len(e.rules(testAlice)) != 0 ||
		!strings.Contains(page, "changed. Check the new list") {
		t.Fatalf("a new match was not shown: %d", code)
	}
	e.saved(fields(page))

	form = e.previewed2("github__" + reviewWrite + ourRepo)
	e.offer(reviewWrite, false, `{"type":"object","properties":{"owner":{"type":"string"}}}`)
	if code, _ := e.save(form); code != http.StatusBadRequest {
		t.Errorf("a tool that lost its field was saved: %d", code)
	}
	forged := form.Get(futureField)
	form.Set(futureField, strings.Replace(forged, `repo="mcp-auth-proxy"`, `repo~="*"`, 1))
	if code, _ := e.save(form); code != http.StatusBadRequest {
		t.Errorf("other conditions than those on the page were saved: %d", code)
	}
}

// previewed2 is previewed for a user who has rules.
func (e *forgeUI) previewed2(text string) url.Values {
	e.t.Helper()
	code, page := e.preview(text)
	if code != http.StatusOK {
		e.t.Fatalf("preview of %s: %d", text, code)
	}
	return fields(page)
}

func TestConditionsThatFitNoToolAreRefused(t *testing.T) {
	e := newRepoUI(t)
	e.offer("cased", true, `{"type":"object","Properties":{"ref":{"type":"string"}}}`)
	e.offer("cased_type", true, `{"type":"object","properties":{"ref":{"Type":"string"}}}`)
	e.offer("narrow", true, `{"type":"object","properties":{"ref":{"type":"string",
		"enum":["read","write"],"const":"read"}}}`)
	for text, want := range map[string]string{
		`github__search_code(repo="x")`:           "it has no field repo. Text fields of the matching tools: query (1 of 1,",
		`github__pull_request_read(method="all")`: "method never has this value",
		`github__cased_type(ref="x")`:             "ref is not a text field",
		`github__cased(ref="x")`:                  "it has no field ref",
		`github__narrow(ref="write")`:             "ref never has this value",
		`github__*(branch="x")`:                   "7 more do not fit either",
		`github__pull_*(owner="a", owner="b")`:    "more than one condition",
		`github__pull_*()`:                        "has the form",
		`github__pull_*(owner="a") or so`:         "can follow the closing parenthesis",
	} {
		code, page := e.preview(text)
		form := fields(page)
		if code != http.StatusBadRequest || !strings.Contains(html.UnescapeString(page), want) ||
			len(form[toolField])+len(form[futureField]) != 0 {
			t.Errorf("%s: %d, %v, message shown %v", text, code, form, strings.Contains(page, want))
		}
	}
	_, page := e.preview("github__pull_*")
	if !strings.Contains(page, "method (2 of 2, required by 0), owner (2 of 2, required by 2)") {
		t.Error("the preview does not name the fields")
	}
}

func (e *forgeUI) try(form url.Values, tool, arguments string) string {
	e.t.Helper()
	form = url.Values(http.Header(form).Clone())
	form.Set(sampleToolField, "github__"+tool)
	form.Set(sampleField, arguments)
	form.Set(checkField, "1")
	code, page := e.save(form)
	_, text, _ := strings.Cut(page, `name="sample" rows`)
	_, text, _ = strings.Cut(text, ">")
	text, _, _ = strings.Cut(text, "</textarea>")
	if code != http.StatusOK || html.UnescapeString(text) != arguments ||
		!strings.Contains(page, "<option selected>github__"+tool+"</option>") {
		e.t.Fatalf("%d, the call changed to %s", code, text)
	}
	return section(e.t, page, `data-testid="sample-result"`, "</div>")
}

func TestSampleCallShowsTheDecision(t *testing.T) {
	e := newRepoUI(t)
	form := e.previewed("github__pull_*" + ourRepo)
	thread := `{"owner":"tamcore","repo":"mcp-auth-proxy","method":"resolve_thread","threadId":"T_other"}`
	if got := e.try(form, reviewWrite, thread); !strings.Contains(got, noCodeNeeded) {
		t.Errorf("a thread method with the fields of the repository: %s", got) // what the warning is about
	}
	if got := e.try(form, pullRead, `{"owner":"tamcore","repo":"example-app"}`); !strings.Contains(got, usualApproval) ||
		!strings.Contains(got, "repo does not match") || strings.Contains(got, "example-app") {
		t.Errorf("another repository: %s", got)
	}
	if got := e.try(form, pullRead, `{"owner":`); !strings.Contains(got, "not a JSON object") {
		t.Errorf("broken JSON: %s", got)
	}
	if len(e.rules(testAlice)) != 0 {
		t.Error("trying a call saved a rule")
	}
}

// The result is about what the user entered, never about an example.
func TestSampleCallKeepsTheInput(t *testing.T) {
	e := newRepoUI(t)
	form := e.previewed("github__pull_*" + ourRepo)
	want := func(tool, arguments, reason string) {
		t.Helper()
		got := e.try(form, tool, arguments)
		if !strings.Contains(got, usualApproval) || !strings.Contains(got, reason) {
			t.Errorf("%s with %q: %s", tool, arguments, got)
		}
	}
	want(pullRead, "", "not a JSON object")
	want("search_code", ourArgs, "not in the list above any more")
	e.srv.RemoveTools(pullRead)
	want(pullRead, ourArgs, "not in the list above any more")
	if len(e.rules(testAlice)) != 0 {
		t.Error("trying a call saved a rule")
	}
}

func TestSampleCallWithAMethod(t *testing.T) {
	e := newRepoUI(t)
	thread := `{"owner":"tamcore","repo":"mcp-auth-proxy","method":"resolve_thread","threadId":"T_other"}`
	narrow := e.previewed(`github__` + reviewWrite + `(owner="tamcore", repo="mcp-auth-proxy", method="create")`)
	for method, want := range map[string]string{"create": noCodeNeeded, "resolve_thread": usualApproval,
		"unresolve_thread": usualApproval} {
		call := strings.Replace(thread, "resolve_thread", method, 1)
		if got := e.try(narrow, reviewWrite, call); !strings.Contains(got, want) {
			t.Errorf("%s with a condition for the method: %s", method, got)
		}
	}
	narrow.Set(newPatternField, "github__"+reviewWrite)
	_, page := e.save(narrow)
	wide := fields(page)
	if !strings.Contains(page, `">This rule also allows it with any arguments`) {
		t.Error("the overlap is not shown")
	}
	if got := e.try(wide, reviewWrite, thread); !strings.Contains(got, noCodeNeeded) ||
		!strings.Contains(got, "any arguments") {
		t.Errorf("with the unconditional tool: %s", got)
	}
}

func TestPreviewDecidesTheSharedCases(t *testing.T) {
	raw, err := os.ReadFile("../toolselect/testdata/calls.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Schema json.RawMessage
		Calls  []struct {
			Conditions, Arguments string
			Match                 bool
		}
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	e := newForgeUI(t)
	e.offer("shared", true, string(cases.Schema))
	for _, tc := range cases.Calls {
		got := e.try(e.previewed("github__shared"+tc.Conditions), "shared", tc.Arguments)
		if strings.Contains(got, noCodeNeeded) != tc.Match || strings.Contains(got, usualApproval) == tc.Match {
			t.Errorf("%s, %s: %s", tc.Conditions, tc.Arguments, got)
		}
	}
}

// The form names the clients too, because the selection can still change.
func TestOtherRulesWithoutConditionsAreNamed(t *testing.T) {
	e := newRepoUI(t)
	wide := e.previewed("github__" + pullRead)
	wide.Set(nameField, "everything")
	id := e.saved(wide).ID
	const mark = `data-testid="other-rules"`
	want := func(text string) {
		t.Helper()
		form := e.form(scopeAll)
		form.Set(newPatternField, "github__pull_*"+ourRepo)
		_, page := e.save(form)
		if strings.Count(page, mark) != 1 || !strings.Contains(section(t, page, mark, "</p>"), text) {
			t.Errorf("the page does not say %q", text)
		}
	}
	want("The rule everything allows it with any arguments for ")
	want(`data-rule-other="` + aliceKey + `"`)
	wide.Set("id", e.editValue(id))
	wide.Set(scopeField, scopeAll)
	if code, _ := e.save(wide); code != http.StatusSeeOther {
		t.Fatal(code)
	}
	want(`data-rule-other="*">The rule everything allows it with any arguments for all your clients.`)
}

// A move has a second place that the condition for the first one says nothing
// about.
func TestFormNamesTheSecondPlaceOfAMove(t *testing.T) {
	e := newRepoUI(t)
	e.offer("bm_move", false, `{"type":"object","required":["project"],"properties":{"project":{"type":"string"},
		"identifier":{"type":"string"},"destination_project":{"type":"string"}}}`)
	form := e.previewed(`github__bm_move(project="notes")`)
	e.saved(form)
	if page := e.page("?edit=" + e.rules(testAlice)[0].ID); !strings.Contains(page,
		"Not compared: destination_project, identifier") {
		t.Error("the form does not name the other fields")
	}
	if got := e.try(form, "bm_move", `{"project":"notes","destination_project":"other"}`); !strings.Contains(got,
		noCodeNeeded) {
		t.Errorf("a move to another project: %s", got)
	}
}

// Both patterns cover list_issue_types. Each choice counts for itself, whatever
// the boxes of the single tools say.
func TestOverlappingPatternsAreNamedForEachTool(t *testing.T) {
	e := newRepoUI(t)
	form := e.previewed("github__*" + ourRepo)
	form.Set(newPatternField, "github__list_*"+ourRepo)
	_, page := e.save(form)
	form = fields(page)
	if len(form[patternField]) != 2 {
		t.Fatalf("patterns %v", form[patternField])
	}
	form[futureField] = slices.Clone(form[patternField]) // no single tool
	want := func(patterns ...string) {
		t.Helper()
		rule := e.saved(form)
		_, row, _ := strings.Cut(e.page("?edit="+rule.ID), `data-rule-limited="github__list_issue_types"`)
		row, _, _ = strings.Cut(row, "</li>")
		for _, name := range []string{"github__*", "github__list_*"} {
			_, mark, ok := strings.Cut(row, "data-rule-by=")
			for ok && !strings.Contains(mark[:strings.Index(mark, "</p>")], "allowed by "+name+" with") {
				_, mark, ok = strings.Cut(mark, "data-rule-by=")
			}
			isShown := ok && !strings.Contains(mark[:strings.Index(mark, ">")], " hidden")
			if isShown != slices.Contains(patterns, name) {
				t.Errorf("%s marked %v, want %v", name, isShown, patterns)
			}
		}
		if len(rule.Patterns) != len(patterns) {
			t.Errorf("saved %s", selectors(rule))
		}
		form = fields(e.page("?edit=" + rule.ID))
	}
	want("github__*", "github__list_*")
	form[futureField] = slices.DeleteFunc(form[futureField], func(v string) bool { return strings.Contains(v, " *(") })
	want("github__list_*")
}
