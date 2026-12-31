package webui

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// linkLamp gives the server lamp oauth and links an account of alice.
func (e *ruleUI) linkLamp(token string) (provider string) {
	e.t.Helper()
	servers := e.ui.cfg.Upstreams
	servers[0].OAuth = &config.UpstreamOAuthConfig{AuthorizeURL: "https://login.invalid/a",
		TokenURL: "https://login.invalid/t", ClientID: "c"}
	if err := e.st.SaveUpstreamToken(e.t.Context(), &store.UpstreamToken{Upstream: lamp, UserID: "u_" + testAlice,
		Server: servers[0].TokenServer(), AccessToken: token}); err != nil {
		e.t.Fatal(err)
	}
	linked, err := e.st.LinkedUpstreams(e.t.Context(), "u_"+testAlice)
	if err != nil {
		e.t.Fatal(err)
	}
	return upstream.ProviderOf(&servers[0], linked[lamp])
}

func TestAnotherLinkNeedsANewRule(t *testing.T) {
	e := newRuleUI(t)
	first := e.linkLamp("first")
	old := store.ToolTarget{Provider: first, Server: lamp, Tool: lampTool}
	form := e.form(scopeSelected, aliceKey)
	form.Set(toolField, e.ui.toolValue(old))
	if code, body := e.save(form); code != http.StatusSeeOther {
		t.Fatalf("save: %d, %s", code, body)
	}
	const stale = `data-testid="rule-stale"`
	if strings.Contains(e.page(""), stale) {
		t.Error("the rule is marked before the link changed")
	}

	second := e.linkLamp("second")
	if first == second || second == "" {
		t.Fatalf("both links are %q", second)
	}
	if !strings.Contains(e.page(""), stale) {
		t.Error("the rule of the old link is not marked")
	}
	if strings.Contains(portalBody(t, e.ts, e.alice), "except for tools on the") {
		t.Error("the portal says that the key can call without a code")
	}
	if code, body := e.save(form); code != http.StatusBadRequest || !strings.Contains(body, serverChanged) {
		t.Errorf("a form from before the new link: %d", code)
	}
	id := e.rules(testAlice)[0].ID
	form.Set("id", e.editValue(id))
	form.Set(toolField, e.ui.toolValue(store.ToolTarget{Provider: second, Server: lamp, Tool: lampTool}))
	if code, _ := e.save(form); code != http.StatusSeeOther || strings.Contains(e.page(""), stale) {
		t.Errorf("selecting the tool again: %d", code)
	}
}

func TestAlwaysAllowNeedsTheLinkOfTheRequest(t *testing.T) {
	e := newRuleUI(t)
	first := e.linkLamp("first")
	key, err := e.st.KeyByID(t.Context(), aliceKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.Block(t.Context(), key, store.ToolTarget{Provider: first, Server: lamp, Tool: lampTool}); err != nil {
		t.Fatal(err)
	}
	ch, err := e.st.PendingChallenge(t.Context(), aliceKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(portalBody(t, e.ts, e.alice), allowPath(ch.ID)) {
		t.Fatal("no Always allow for the current link")
	}
	e.linkLamp("second")
	if strings.Contains(portalBody(t, e.ts, e.alice), allowPath(ch.ID)) {
		t.Error("Always allow is offered for the old link")
	}
	if code, _ := postForm(t, e.ts, e.alice, allowPath(ch.ID), nil); code != http.StatusConflict {
		t.Errorf("always allow after a new link: %d", code)
	}
	if err := e.st.DeleteUpstreamToken(t.Context(), lamp, "u_"+testAlice); err != nil {
		t.Fatal(err)
	}
	if code, _ := postForm(t, e.ts, e.alice, allowPath(ch.ID), nil); code != http.StatusConflict {
		t.Errorf("always allow without a link: %d", code)
	}
	if len(e.rules(testAlice)) != 0 {
		t.Error("a rule was saved")
	}
	e.wantStatus(ch.ID, store.ChallengePending)
}

func TestAnotherConfiguredCredentialNeedsANewDecision(t *testing.T) {
	const secret = "configured-credential"
	e := newRuleUI(t)
	ch := e.block(lampTool)
	if code, body := e.save(e.form(scopeSelected, aliceKey)); code != http.StatusSeeOther {
		t.Fatalf("save: %d, %s", code, body)
	}
	changed := e.lamp
	changed.Headers = map[string]string{"Authorization": secret}
	e.ui.cfg.Upstreams[0] = identified(changed)
	list, form, portal := e.page(""), e.page("?edit="+e.rules(testAlice)[0].ID), portalBody(t, e.ts, e.alice)
	if !strings.Contains(list, `data-testid="rule-stale"`) || !strings.Contains(form, "credential changed") {
		t.Error("the old selection is not marked")
	}
	if strings.Contains(portal, allowPath(ch.ID)) {
		t.Error("Always allow is offered for the old credential")
	}
	if code, _ := postForm(t, e.ts, e.alice, allowPath(ch.ID), nil); code != http.StatusConflict {
		t.Errorf("always allow after the change: %d", code)
	}
	for _, body := range []string{list, form, portal} {
		if strings.Contains(body, secret) || strings.Contains(body, e.ui.cfg.Upstreams[0].Provider()) {
			t.Error("the page has the credential or its fingerprint")
		}
	}
	e.wantStatus(ch.ID, store.ChallengePending)
}
