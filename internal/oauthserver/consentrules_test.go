package oauthserver

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const (
	sharedServer = "shared"
	forAlice     = "for-alice" // see withAccounts; here with oauth
	noToolCalls  = "It does not authorize tool calls."
)

// ruleServer is an authorization server whose users can have whitelist rules.
type ruleServer struct {
	*Server
	t          *testing.T
	alice, bob *store.User
	login      func(*store.User)
}

func newRuleServer(t *testing.T) *ruleServer {
	t.Helper()
	e := &ruleServer{Server: newTestServer(t), t: t}
	e.alice, e.bob, e.login = withAccounts(t, e.Server)
	ups := slices.Clone(e.cfg.Upstreams)
	ups[0].OAuth = &config.UpstreamOAuthConfig{AuthorizeURL: "https://idp.invalid/a",
		TokenURL: "https://idp.invalid/t", ClientID: "c"}
	e.configure(append(ups, config.UpstreamConfig{Name: sharedServer, URL: "https://mcp.example/s"}))
	e.link("first")
	return e
}

func (e *ruleServer) configure(ups []config.UpstreamConfig) {
	e.cfg.Upstreams = config.WithProviders(ups, []byte("k"))
}

// link is a new link of alice's account at her server.
func (e *ruleServer) link(token string) {
	e.t.Helper()
	if err := e.store.SaveUpstreamToken(e.t.Context(), &store.UpstreamToken{Upstream: forAlice, UserID: e.alice.ID,
		Server: e.cfg.Upstreams[0].TokenServer(), AccessToken: token, RefreshToken: "r"}); err != nil {
		e.t.Fatal(err)
	}
}

// target is a tool of a server that the user reaches now.
func (e *ruleServer) target(u *store.User, server, tool string) store.ToolTarget {
	e.t.Helper()
	servers, err := upstream.ReachableBy(e.t.Context(), e.store, u, e.cfg.Upstreams)
	if err != nil {
		e.t.Fatal(err)
	}
	i := slices.IndexFunc(servers, func(r upstream.Reachable) bool { return r.Name == server })
	if i < 0 || servers[i].Identity == "" {
		e.t.Fatalf("%s does not reach %s", u.Username, server)
	}
	return store.ToolTarget{Provider: servers[i].Identity, Server: server, Tool: tool}
}

func (e *ruleServer) rule(id string, u *store.User, all bool, tools ...store.ToolTarget) {
	e.t.Helper()
	if err := e.store.SaveToolRule(e.t.Context(), &store.ToolRule{ID: id, UserID: u.ID, AllKeys: all, Tools: tools,
		CreatedAt: time.Now()}, true); err != nil {
		e.t.Fatal(err)
	}
}

func (e *ruleServer) open() (int, string) {
	rec := httptest.NewRecorder()
	e.HandleAuthorize(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authorizeQuery("v").Encode(), nil))
	return rec.Code, rec.Body.String()
}

// A new key falls under the account's rules for all clients, so the page must
// not say that no call is authorized.
func TestConsentNamesToolsThatRulesForAllClientsAllow(t *testing.T) {
	e := newRuleServer(t)
	e.rule("r_1", e.alice, true, e.target(e.alice, forAlice, "read"), e.target(e.alice, sharedServer, "read"))
	e.rule("r_2", e.alice, false, e.target(e.alice, forAlice, "write")) // for selected keys, so not for a new one
	e.rule("r_3", e.alice, true, e.target(e.alice, forAlice, "read"))   // the same tool again
	e.rule("r_4", e.bob, true, e.target(e.bob, sharedServer, "bobs"))
	_, body := e.open()
	if strings.Count(body, ">for-alice__read<") != 1 || !strings.Contains(body, ">shared__read<") ||
		strings.Contains(body, "__write") || strings.Contains(body, "__bobs") || strings.Contains(body, noToolCalls) {
		t.Errorf("alice's page: %s", body)
	}
	e.login(e.bob)
	if _, body = e.open(); !strings.Contains(body, ">shared__bobs<") || strings.Contains(body, "__read") {
		t.Errorf("bob's page: %s", body)
	}
	if _, err := e.store.DB().ExecContext(t.Context(), `ALTER TABLE tool_rules RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.open(); code != http.StatusInternalServerError {
		t.Errorf("with a store failure: %d", code)
	}
}

// TestConsentIsForTheRulesThatApply changes what a new key could call at once
// while the consent page is open.
func TestConsentIsForTheRulesThatApply(t *testing.T) {
	const listed = ">for-alice__read<"
	for name, tc := range map[string]struct {
		change func(*ruleServer)
		lists  bool
	}{
		"another link": {func(e *ruleServer) { e.link("second") }, false},
		"no link": {func(e *ruleServer) {
			if err := e.store.DeleteUpstreamToken(e.t.Context(), forAlice, e.alice.ID); err != nil {
				e.t.Fatal(err)
			}
		}, false},
		"replaced server": {func(e *ruleServer) {
			ups := slices.Clone(e.cfg.Upstreams)
			ups[0].URL, ups[0].OAuth = "https://mcp.example/replaced", nil
			e.configure(ups)
		}, false},
		"removed rule": {func(e *ruleServer) {
			if err := e.store.DeleteToolRule(e.t.Context(), e.alice.ID, "r_1", 1, nil); err != nil {
				e.t.Fatal(err)
			}
		}, false},
		"one more tool": {func(e *ruleServer) {
			e.rule("r_2", e.alice, true, e.target(e.alice, sharedServer, "write"))
		}, true},
	} {
		e := newRuleServer(t)
		e.rule("r_1", e.alice, true, e.target(e.alice, forAlice, "read"))
		if _, body := e.open(); !strings.Contains(body, listed) {
			t.Fatalf("%s: the first page: %s", name, body)
		}
		form := openConsent(t, e.Server, authorizeQuery("v"))
		tc.change(e)
		rec := submitConsent(e.Server, form)
		page := rec.Body.String()
		if rec.Code != http.StatusConflict || rec.Header().Get("Location") != "" ||
			strings.Contains(page, listed) != tc.lists || strings.Contains(page, noToolCalls) == tc.lists {
			t.Errorf("%s: status %d, page %s", name, rec.Code, page)
		}
		wantKeys(t, e.Server, 0)
		if rec := submitConsent(e.Server, hiddenFields(t, page)); rec.Code != http.StatusFound {
			t.Errorf("%s: a decision on the new page: %d", name, rec.Code)
		}
		wantKeys(t, e.Server, 1)
	}
}

func TestConsentStaysValidWithoutAnEffectiveChange(t *testing.T) {
	e := newRuleServer(t)
	e.rule("r_1", e.alice, true, e.target(e.alice, forAlice, "read"), e.target(e.alice, sharedServer, "read"))
	form := openConsent(t, e.Server, authorizeQuery("v"))
	old, err := e.store.GetUpstreamToken(t.Context(), forAlice, e.alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	refreshed := *old
	refreshed.AccessToken = "refreshed"
	if err := e.store.ReplaceUpstreamToken(t.Context(), old, &refreshed); err != nil {
		t.Fatal(err)
	}
	e.rule("r_2", e.bob, true, e.target(e.bob, sharedServer, "write"))
	e.rule("r_3", e.alice, false, e.target(e.alice, sharedServer, "write"))
	e.rule("r_4", e.alice, true, e.target(e.alice, sharedServer, "read")) // already allowed
	if rec := submitConsent(e.Server, form); rec.Code != http.StatusFound {
		t.Fatalf("status %d", rec.Code)
	}
	key := wantKeys(t, e.Server, 1)[0]
	if _, err := e.store.MatchToolRule(t.Context(), key.ID, e.target(e.alice, forAlice, "read"), nil); err != nil {
		t.Errorf("the page promised for-alice__read: %v", err)
	}
}

func TestConsentBindsSchedulesEvenOutsideTheWindow(t *testing.T) {
	e := newRuleServer(t)
	s := &store.Schedule{ID: "s_lunch", Name: "Lunch", UserID: e.alice.ID, Start: "2050-06-01T12:00", Zone: "UTC",
		Repeat: "daily", Minutes: 15, ReadOnly: true}
	ctx := t.Context()
	if err := e.store.SaveSchedule(ctx, s); err != nil {
		t.Fatal(err)
	}
	read := e.target(e.alice, forAlice, "read")
	r := &store.ToolRule{ID: "r_lunch", UserID: e.alice.ID, AllKeys: true, Schedule: s, Tools: []store.ToolTarget{read},
		Patterns: []store.ToolPattern{{Server: read.Server, Provider: read.Provider, Pattern: "list_*"}}}
	if err := e.store.SaveToolRule(ctx, r, true); err != nil {
		t.Fatal(err)
	}
	_, body := e.open()
	for _, want := range []string{"for-alice__read", "for-alice__list_*", "Daily", "Read-only", "15 min"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(body, "at once, without a code") {
		t.Fatal("future grant shown as unconditional")
	}
	form := openConsent(t, e.Server, authorizeQuery("v"))
	rows, err := e.store.ListSchedules(ctx, e.alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	rows[0].ReadOnly = false
	if err := e.store.SaveSchedule(ctx, rows[0]); err != nil {
		t.Fatal(err)
	}
	if rec := submitConsent(e.Server, form); rec.Code != http.StatusConflict {
		t.Errorf("changed grant: %d", rec.Code)
	}
}
