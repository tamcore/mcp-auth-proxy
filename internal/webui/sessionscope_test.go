package webui

import (
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	fan       = "fan"
	authorize = "/portal/key/authorize"
	endOne    = "/portal/key/end-session"
)

// newScopeUI is a ruleUI in which alice's first key has the servers lamp and fan.
func newScopeUI(t *testing.T) *ruleUI {
	t.Helper()
	e := newRuleUI(t)
	e.ui.cfg.Upstreams = append(slices.Clone(e.ui.cfg.Upstreams),
		identified(config.UpstreamConfig{Name: fan, URL: "https://fan.invalid"}))
	if err := e.st.UpdateKeyUpstreams(t.Context(), aliceKey, "u_"+testAlice, []string{lamp, fan}); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *ruleUI) scope(server string) store.Scope {
	e.t.Helper()
	i := slices.IndexFunc(e.ui.cfg.Upstreams, func(u config.UpstreamConfig) bool { return u.Name == server })
	return store.Scope{Server: server, Provider: e.ui.cfg.Upstreams[i].Provider()}
}

func (e *ruleUI) sessionForm(value string, more ...string) url.Values {
	f := url.Values{"id": {aliceKey}, sessionField: {value}}
	for i := 0; i+1 < len(more); i += 2 {
		f.Set(more[i], more[i+1])
	}
	return f
}

// open names the servers of the open sessions of alice's first key.
func (e *ruleUI) open() string {
	e.t.Helper()
	sessions, err := e.st.SessionsOfUser(e.t.Context(), "u_"+testAlice, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	names := make([]string, 0, len(sessions[aliceKey]))
	for _, s := range sessions[aliceKey] {
		names = append(names, scopeName(s.Scope))
	}
	return strings.Join(names, ", ")
}

func (e *ruleUI) wantOpen(what, want string) {
	e.t.Helper()
	if got := e.open(); got != want {
		e.t.Errorf("%s: open sessions %q, want %q", what, got, want)
	}
}

func (e *ruleUI) post(what, path string, form url.Values, want int) string {
	e.t.Helper()
	code, body := postForm(e.t, e.ts, e.alice, path, form)
	if code != want {
		e.t.Errorf("%s: status %d, want %d", what, code, want)
	}
	return body
}

func TestAuthorizeAheadNeedsAChoice(t *testing.T) {
	e := newScopeUI(t)
	stale := e.ui.sessionValue(store.Scope{Server: fan, Provider: "config:old"})
	for name, value := range map[string]string{
		"missing": "", "unknown": "everything", "name only": lamp, "plain provider": e.scope(lamp).Provider,
		"stale": stale, "end-all value": sessionEvery, "case": "ALL",
	} {
		body := e.post(name, authorize, e.sessionForm(value, fieldFor, "2h", formOneOff, "1"), http.StatusBadRequest)
		if !strings.Contains(body, `name="for" value="2h"`) || !strings.Contains(body, "hoose") {
			t.Errorf("%s: the form does not explain the refusal or lost the input", name)
		}
	}
	if err := e.st.UpdateKeyUpstreams(t.Context(), aliceKey, "u_"+testAlice, []string{lamp}); err != nil {
		t.Fatal(err)
	}
	e.post("server of another key", authorize, e.sessionForm(e.ui.sessionValue(e.scope(fan))), http.StatusBadRequest)
	e.wantOpen("refused choices", "")
	body := portalBody(t, e.ts, e.alice)
	if strings.Contains(body, e.scope(lamp).Provider) || !strings.Contains(body, `" selected>lamp only</option>`) {
		t.Error("the only server is not chosen already, or the page has its fingerprint")
	}
}

func TestSessionsOfAKeyAreIndependent(t *testing.T) {
	e := newScopeUI(t)
	lampValue, fanValue := e.ui.sessionValue(e.scope(lamp)), e.ui.sessionValue(e.scope(fan))
	if strings.Contains(portalBody(t, e.ts, e.alice), "</option> selected") {
		t.Error("a key with two servers has a choice already")
	}
	e.post("lamp", authorize, e.sessionForm(lampValue), http.StatusSeeOther)
	e.post("fan for 2h", authorize, e.sessionForm(fanValue, fieldFor, "2h", formOneOff, "1"), http.StatusSeeOther)
	e.wantOpen("both", "fan, lamp")
	body := portalBody(t, e.ts, e.alice)
	for _, want := range []string{"lamp authorized until", "fan authorized until", "calls to other servers need a code",
		"End all sessions", "Renew session"} {
		if !strings.Contains(body, want) {
			t.Errorf("the portal does not say %q", want)
		}
	}
	e.post("end fan", endOne, e.sessionForm(fanValue), http.StatusSeeOther)
	e.wantOpen("fan ended", "lamp")
	e.post("end fan again", endOne, e.sessionForm(fanValue), http.StatusSeeOther)
	e.post("no choice", endOne, e.sessionForm(""), http.StatusSeeOther)
	e.wantOpen("nothing else ended", "lamp")

	e.post("all servers", authorize, e.sessionForm(sessionAll), http.StatusSeeOther)
	e.wantOpen("all servers", "all servers, lamp")
	if body := portalBody(t, e.ts, e.alice); !strings.Contains(body, "all servers authorized until") ||
		!strings.Contains(body, "It covers every server until it ends") {
		t.Error("the portal does not say that the session covers everything")
	}
	e.post("fan only, all stays", authorize, e.sessionForm(fanValue), http.StatusSeeOther)
	e.wantOpen("no narrowing by itself", "all servers, fan, lamp")
	e.post("instead", authorize, e.sessionForm(fanValue, fieldInstead, "1"), http.StatusSeeOther)
	e.wantOpen("narrowed", "fan, lamp")
	e.post("end all", endOne, e.sessionForm(sessionEvery), http.StatusSeeOther)
	e.wantOpen("ended", "")
}

func TestReplacedServerLeavesAnUnusedSession(t *testing.T) {
	e := newScopeUI(t)
	value := e.ui.sessionValue(e.scope(fan))
	e.post("fan", authorize, e.sessionForm(value), http.StatusSeeOther)
	ups := slices.Clone(e.ui.cfg.Upstreams)
	ups[len(ups)-1].URL = "https://other.invalid"
	e.ui.cfg.Upstreams = config.WithProviders(ups, []byte("k"))
	body := portalBody(t, e.ts, e.alice)
	if !strings.Contains(body, "not used: the server or its account changed") || strings.Contains(body, "Renew session") {
		t.Error("the portal shows the session as usable")
	}
	e.post("renew", authorize, e.sessionForm(value), http.StatusBadRequest)
	e.post("end", endOne, e.sessionForm(value), http.StatusSeeOther)
	e.wantOpen("ended", "")
}

func TestApproveAllIsForTheOwnerOnly(t *testing.T) {
	e := newScopeUI(t)
	ch := e.block(lampTool)
	path := "/portal/pending/" + ch.ID + "/approve-all"
	body := portalBody(t, e.ts, e.alice)
	first := regexp.MustCompile(`<button class="btn wrap-anywhere">([^<]*)</button>`).FindStringSubmatch(body)
	if len(first) != 2 || first[1] != "Approve lamp only · 8h" || !strings.Contains(body, path) ||
		!strings.Contains(body, "Approve all servers · 8h") {
		t.Errorf("the card offers %q", first)
	}
	if code, _ := postForm(t, e.ts, e.cookie(testBob), path, nil); code != http.StatusNotFound {
		t.Errorf("bob: status %d", code)
	}
	if code, _ := postForm(t, e.ts, nil, path, nil); code != http.StatusFound {
		t.Errorf("signed out: status %d", code)
	}
	e.wantOpen("refused", "")
	if body := e.post("alice", path, nil, http.StatusOK); !strings.Contains(body, "All servers of the key") {
		t.Error("the result does not name the scope")
	}
	e.wantOpen("approved", "all servers")
	e.post("again", path, nil, http.StatusGone)

	if err := e.st.EndSessions(t.Context(), aliceKey, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := e.st.UpdateKeyUpstreams(t.Context(), aliceKey, "u_"+testAlice, []string{lamp}); err != nil {
		t.Fatal(err)
	}
	e.block(lampTool)
	if body := portalBody(t, e.ts, e.alice); strings.Contains(body, "approve-all") {
		t.Error("a key with one server offers all servers")
	}
}

// ends returns the ends of the open sessions of alice's first key by server.
func (e *ruleUI) ends() map[string]time.Time {
	e.t.Helper()
	sessions, err := e.st.SessionsOfUser(e.t.Context(), "u_"+testAlice, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]time.Time{}
	for _, s := range sessions[aliceKey] {
		out[scopeName(s.Scope)] = s.ExpiresAt
	}
	return out
}

func TestConflictingChoicesChangeNoSession(t *testing.T) {
	e := newScopeUI(t)
	fanValue := e.ui.sessionValue(e.scope(fan))
	e.post("fan", authorize, e.sessionForm(fanValue, fieldFor, "2h", formOneOff, "1"), http.StatusSeeOther)
	e.post("all", authorize, e.sessionForm(sessionAll, fieldFor, "3h", formOneOff, "1"), http.StatusSeeOther)
	before := e.ends()
	for name, form := range map[string]url.Values{
		"the usual time": e.sessionForm(sessionAll, fieldInstead, "1"),
		"a custom time":  e.sessionForm(sessionAll, fieldInstead, "1", fieldFor, "5h", formOneOff, "1"),
	} {
		body := e.post(name, authorize, form, http.StatusBadRequest)
		if !strings.Contains(body, "exclude each other") ||
			!strings.Contains(body, `name="instead" value="1" checked aria-invalid`) ||
			!strings.Contains(body, `<option value="all" selected>`) {
			t.Errorf("%s: the form does not show the conflict", name)
		}
		if after := e.ends(); len(after) != 2 || !maps.Equal(before, after) {
			t.Errorf("%s: sessions %v, before %v", name, after, before)
		}
	}
}

func TestDefaultTimeIgnoresACustomOne(t *testing.T) {
	e := newScopeUI(t)
	form := e.sessionForm(sessionAll, fieldFor, "12h", fieldUntil, "2020-01-01T00:00")
	e.post("the default", authorize, form, http.StatusSeeOther)
	key, err := e.st.KeyByID(t.Context(), aliceKey)
	if err != nil {
		t.Fatal(err)
	}
	usual := e.ui.cfg.SessionTTL
	if key.TTLSeconds > 0 {
		usual = time.Duration(key.TTLSeconds) * time.Second
	}
	if left := time.Until(e.ends()["all servers"]); left > usual || left < usual-time.Minute {
		t.Errorf("the session lasts %v, want %v", left, usual)
	}
}
