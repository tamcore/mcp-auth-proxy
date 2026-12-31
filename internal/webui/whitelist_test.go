package webui

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	lamp, lampTool = "lamp", "turn_on"
	digest         = "GitHub digest"
	aliceKey       = "k_alice"
	aliceTablet    = "k_tablet"
	bobKey         = "k_bob"
	ownLamp        = "us_lamp"
	serverChanged  = "changed after you opened the form"
)

type ruleUI struct {
	t     *testing.T
	st    *store.Store
	ts    *httptest.Server
	g     *gate.Gate
	ui    *WebUI
	alice *http.Cookie
	lamp  config.UpstreamConfig
}

// identified gives a server the identity that serve gives it.
func identified(c config.UpstreamConfig) config.UpstreamConfig {
	return config.WithProviders([]config.UpstreamConfig{c}, []byte("k"))[0]
}

// newRuleUI gives alice two keys with the same label and bob one, all with the
// server lamp, and logs alice in.
func newRuleUI(t *testing.T) *ruleUI {
	t.Helper()
	e := &ruleUI{t: t, lamp: identified(config.UpstreamConfig{Name: lamp, URL: toolsUpstream(t)})}
	e.st, e.ts, e.g, e.ui = newTestWebUI(t, func(c *config.Config) { c.Upstreams = []config.UpstreamConfig{e.lamp} })
	for _, name := range []string{testAlice, testBob} {
		u := &store.User{ID: "u_" + name, Username: name, PasswordHash: "x", CreatedAt: time.Now().UTC()}
		if err := e.st.CreateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
	}
	for id, owner := range map[string]string{aliceKey: testAlice, aliceTablet: testAlice, bobKey: testBob} {
		userID := "u_" + owner
		k := &store.Key{ID: id, Kind: store.KeyKindStatic, Label: testClaude, SecretHash: id,
			Upstreams: []string{lamp}, CreatedAt: time.Now().UTC(), UserID: &userID}
		if err := e.st.CreateKey(t.Context(), k); err != nil {
			t.Fatal(err)
		}
	}
	e.alice = e.cookie(testAlice)
	return e
}

func (e *ruleUI) cookie(name string) *http.Cookie {
	e.t.Helper()
	user, err := e.st.UserByName(e.t.Context(), name)
	if err != nil {
		e.t.Fatal(err)
	}
	return &http.Cookie{Name: SessionCookie, Value: e.ui.sessions.IssueFor(user)}
}

func (e *ruleUI) target(tool string) store.ToolTarget {
	return store.ToolTarget{Provider: e.lamp.Provider(), Server: lamp, Tool: tool}
}

func (e *ruleUI) form(scope string, clients ...string) url.Values {
	return url.Values{nameField: {digest}, scopeField: {scope}, clientField: clients,
		toolField: {e.ui.toolValue(e.target(lampTool))}}
}

func (e *ruleUI) save(form url.Values) (int, string) {
	e.t.Helper()
	return postForm(e.t, e.ts, e.alice, whitelistPath, form)
}

func (e *ruleUI) rules(user string) []*store.ToolRule {
	e.t.Helper()
	rules, err := e.st.ListToolRules(e.t.Context(), "u_"+user)
	if err != nil {
		e.t.Fatal(err)
	}
	return rules
}

func (e *ruleUI) page(query string) string {
	e.t.Helper()
	return getBody(e.t, e.ts, e.alice, whitelistPath+query)
}

// isNarrow reports whether there is one rule, for alice's first key and one tool.
func isNarrow(rules []*store.ToolRule, tool store.ToolTarget) bool {
	return len(rules) == 1 && !rules[0].AllKeys && slices.Equal(rules[0].KeyIDs, []string{aliceKey}) &&
		slices.Equal(rules[0].Tools, []store.ToolTarget{tool})
}

func TestWhitelistRuleCanBeAddedAndIsShown(t *testing.T) {
	e := newRuleUI(t)
	if !strings.Contains(e.page(""), "No rules yet.") {
		t.Error("the empty list has no hint")
	}
	if body := e.page("?add=1"); strings.Count(body, `name="client"`) != 2 || strings.Contains(body, e.lamp.Provider()) ||
		!strings.Contains(body, `aria-label="lamp__turn_on"`) || strings.Contains(body, bobKey) {
		t.Errorf("choices in the form: %s", body)
	}
	if code, body := e.save(e.form(scopeSelected, aliceKey)); code != http.StatusSeeOther {
		t.Fatalf("add: %d %s", code, body)
	}
	rules := e.rules(testAlice)
	if !isNarrow(rules, e.target(lampTool)) || rules[0].Name != digest {
		t.Fatalf("saved %+v", rules)
	}
	id := rules[0].ID
	if body := e.page(""); !strings.Contains(body, `id="`+id+`"`) || !strings.Contains(body, ">lamp__turn_on<") {
		t.Error("the list does not show the rule")
	}
	if body := e.page("?edit=" + id); strings.Count(body, ` checked`) != 3 { // scope, client, tool
		t.Error("the form does not show the saved choices")
	}
}

func TestWhitelistRuleCanBeEditedAndRemoved(t *testing.T) {
	e := newRuleUI(t)
	if code, body := e.save(e.form(scopeSelected, aliceKey)); code != http.StatusSeeOther {
		t.Fatalf("add: %d %s", code, body)
	}
	id := e.rules(testAlice)[0].ID
	form := e.form(scopeAll, aliceKey) // a client of the hidden list does not count
	form.Set("id", e.editValue(id))
	if code, body := e.save(form); code != http.StatusSeeOther {
		t.Fatalf("edit: %d %s", code, body)
	}
	if rules := e.rules(testAlice); len(rules) != 1 || !rules[0].AllKeys || len(rules[0].KeyIDs) != 0 {
		t.Fatalf("edited %+v", rules)
	}
	if !strings.Contains(e.page(""), "All my clients</li>") {
		t.Error("the list does not show the scope")
	}
	code, _ := postForm(t, e.ts, e.alice, whitelistPath+"/delete", url.Values{"id": {e.removeValue(id)}})
	if code != http.StatusSeeOther {
		t.Errorf("remove: %d", code)
	}
	if rules := e.rules(testAlice); len(rules) != 0 {
		t.Errorf("still there: %+v", rules)
	}
}

func TestWhitelistFormRefusesIncompleteAndForeignChoices(t *testing.T) {
	e := newRuleUI(t)
	set := func(key string, values ...string) func(url.Values) { return func(f url.Values) { f[key] = values } }
	for name, tc := range map[string]struct {
		change  func(url.Values)
		message string
	}{
		"no client":        {set(clientField), "Choose at least one client."},
		"no scope":         {set(scopeField), "Choose selected clients or all"},
		"unknown scope":    {set(scopeField, "every"), "Choose selected clients or all"},
		"no tool":          {set(toolField), "Choose at least one tool."},
		"foreign client":   {set(clientField, aliceKey, bobKey), "not available any more"},
		"label as client":  {set(clientField, testClaude), "not available any more"},
		"unknown server":   {set(toolField, "config:0 "+lampTool), serverChanged},
		"server name only": {set(toolField, lamp+" "+lampTool), serverChanged},
		"server, no tool":  {set(toolField, strings.Fields(e.ui.toolValue(e.target("x")))[0]), serverChanged},
		"plain provider":   {set(toolField, e.lamp.Provider()+" "+lampTool), serverChanged},
		"long name":        {set(nameField, strings.Repeat("ü", 81)), "at most 80 characters"},
	} {
		form := e.form(scopeSelected, aliceKey)
		tc.change(form)
		code, body := e.save(form)
		if code != http.StatusBadRequest || !strings.Contains(body, tc.message) || !strings.Contains(body, "data-rule-form") {
			t.Errorf("%s: %d, message shown %v", name, code, strings.Contains(body, tc.message))
		}
	}
	if rules := e.rules(testAlice); len(rules) != 0 {
		t.Errorf("saved %+v", rules)
	}
}

// saveUnavailable gives alice a rule with a tool that is not offered and a key
// that is then revoked, and replaces the server.
func (e *ruleUI) saveUnavailable() {
	e.t.Helper()
	ctx, now := e.t.Context(), time.Now()
	if err := errors.Join(
		e.st.SaveToolRule(ctx, &store.ToolRule{ID: "r_old", UserID: "u_" + testAlice, Name: digest,
			KeyIDs: []string{aliceKey, aliceTablet}, Tools: []store.ToolTarget{e.target(lampTool), e.target("gone")},
			CreatedAt: now}, true),
		e.st.RevokeKey(ctx, aliceTablet, now),
		e.st.CreateUserUpstream(ctx, &store.UserUpstream{ID: ownLamp, UserID: "u_" + testAlice, Name: lamp,
			URL: e.lamp.URL, CreatedAt: now}),
	); err != nil {
		e.t.Fatal(err)
	}
}

func TestWhitelistKeepsWhatIsUnavailableUntilItIsCleared(t *testing.T) {
	e := newRuleUI(t)
	form := e.form(scopeSelected, aliceKey, aliceTablet)
	gone := e.ui.toolValue(e.target("gone")) // the server does not offer it now
	form.Add(toolField, gone)
	if code, body := e.save(form); code != http.StatusBadRequest || !strings.Contains(body, "does not offer lamp__gone") {
		t.Fatalf("a tool that is not offered: %d %s", code, body)
	}
	e.saveUnavailable()
	id := e.rules(testAlice)[0].ID
	if body := e.page(""); !strings.Contains(body, "rule-stale") || !strings.Contains(body, "(revoked)") {
		t.Error("the list does not mark what is unavailable")
	}
	if body := e.page("?edit=" + id); strings.Count(body, ">not offered now<") != 2 ||
		strings.Count(body, `name="tool"`) != 3 ||
		!strings.Contains(body, "removed or replaced") {
		t.Errorf("the form does not keep the old tools: %s", body)
	}
	form.Set("id", e.editValue(id))
	if code, body := e.save(form); code != http.StatusSeeOther {
		t.Fatalf("keep: %d %s", code, body)
	}
	form.Del("id") // a new rule cannot use the old server or a revoked key
	for _, client := range []string{aliceKey, aliceTablet} {
		form[clientField] = []string{client}
		if code, _ := e.save(form); code != http.StatusBadRequest {
			t.Errorf("a new rule for %s: %d", client, code)
		}
	}
	if rules := e.rules(testAlice); len(rules) != 1 || len(rules[0].KeyIDs) != 2 || len(rules[0].Tools) != 2 {
		t.Errorf("rules %+v", rules)
	}
}

func TestWhitelistOfAnotherUserIsNotFound(t *testing.T) {
	e := newRuleUI(t)
	if code, _ := e.save(e.form(scopeAll)); code != http.StatusSeeOther {
		t.Fatal(code)
	}
	id := e.rules(testAlice)[0].ID
	bob := e.cookie(testBob)
	if body := getBody(t, e.ts, bob, whitelistPath); strings.Contains(body, id) || strings.Contains(body, digest) {
		t.Error("bob sees the rule")
	}
	resp := request(t, e.ts, bob, http.MethodGet, whitelistPath+"?edit="+id, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("edit form: %d", resp.StatusCode)
	}
	form := e.form(scopeSelected, bobKey)
	form.Set("id", e.editValue(id))
	for _, path := range []string{whitelistPath, whitelistPath + "/delete"} {
		if code, _ := postForm(t, e.ts, bob, path, form); code != http.StatusNotFound {
			t.Errorf("%s: %d", path, code)
		}
	}
	if rules := e.rules(testAlice); len(rules) != 1 || !rules[0].AllKeys {
		t.Errorf("alice's rules: %+v", rules)
	}
	if rules := e.rules(testBob); len(rules) != 0 {
		t.Errorf("bob's rules: %+v", rules)
	}
}

func TestWhitelistFailuresAreNotAnEmptyList(t *testing.T) {
	e := newRuleUI(t)
	if _, err := e.st.DB().ExecContext(t.Context(), `ALTER TABLE tool_rule_tools RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	resp := request(t, e.ts, e.alice, http.MethodGet, whitelistPath, nil)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("page: %d", resp.StatusCode)
	}
	if code, _ := e.save(e.form(scopeAll)); code != http.StatusInternalServerError {
		t.Errorf("save: %d", code)
	}
	if resp := request(t, e.ts, e.alice, http.MethodGet, "/", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("portal: %d", resp.StatusCode)
	}
}
