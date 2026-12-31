package webui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	editURLPath = "/portal/upstream/url"
	authHeader  = "Authorization"
)

func bobsOnlyServer(t *testing.T, st *store.Store) *store.UserUpstream {
	t.Helper()
	servers, err := st.ListUserUpstreams(t.Context(), linkUserID)
	if err != nil || len(servers) != 1 {
		t.Fatalf("servers: %d, %v", len(servers), err)
	}
	return servers[0]
}

func TestEditOwnServerURL(t *testing.T) {
	st, ts := newLinkUI(t, "https://idp/token")
	id := ownServer(t, st, testEcho)
	key := bobsKey(t, st, testEcho)
	bob := login(t, ts, testBob, linkPw)
	next := mcpUpstream(t, marker)
	form := url.Values{"id": {id}, urlField: {" " + next + " "}, bearerField: {marker}, nameField: {mineServer}}
	if code, _ := postForm(t, ts, bob, editURLPath, form); code != http.StatusSeeOther {
		t.Fatalf("change URL: status %d", code)
	}
	got := bobsOnlyServer(t, st)
	if got.URL != next || got.Headers[authHeader] != "Bearer "+marker || got.Name != testEcho ||
		strings.Join(savedServers(t, st, key.ID), ",") != got.Name {
		t.Error("did not update the endpoint and token under the key's existing server name")
	}
	if got.ID == id || got.ID == "" {
		t.Error("a changed server must invalidate stale edit forms")
	}
	wantNoMarker(t, "portal after saving", portalBody(t, ts, bob))
	if code, _ := postForm(t, ts, bob, editURLPath, form); code != http.StatusNotFound {
		t.Errorf("stale edit: status %d", code)
	}
}

func TestEditServerDoesNotSendSavedCredentials(t *testing.T) {
	st, ts := newLinkUI(t, "https://idp/token")
	bob := login(t, ts, testBob, linkPw)
	old := &store.UserUpstream{ID: "us_old", UserID: linkUserID, Name: mineServer,
		URL: markedURL("https://old.example"), Headers: map[string]string{authHeader: "Bearer " + marker}}
	if err := st.CreateUserUpstream(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	wantNoMarker(t, "edit form", portalBody(t, ts, bob))
	next := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.Header.Get(authHeader) != "" {
			t.Error("the probe sent a saved credential")
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(next.Close)
	form := url.Values{"id": {old.ID}, urlField: {next.URL}}
	code, body := postForm(t, ts, bob, editURLPath, form)
	if code != http.StatusBadRequest || !strings.Contains(body, `value="`+next.URL+`"`) {
		t.Fatalf("refused probe: status %d or missing plain URL", code)
	}
	form.Set(urlField, next.URL+"/"+marker)
	form.Set(bearerField, marker)
	code, body = postForm(t, ts, bob, editURLPath, form)
	wantNoMarker(t, "refused edit", body)
	if code != http.StatusBadRequest || len(invalidControls(body)) != 1 {
		t.Errorf("refused edit: status %d or missing field error", code)
	}
	got := bobsOnlyServer(t, st)
	if got.ID != old.ID || got.URL != old.URL || got.Headers[authHeader] != old.Headers[authHeader] {
		t.Fatal("a failed edit changed the saved server")
	}
	form = url.Values{"id": {old.ID}, urlField: {mcpUpstream(t, "")}}
	code, _ = postForm(t, ts, bob, editURLPath, form)
	if code != http.StatusSeeOther || len(bobsOnlyServer(t, st).Headers) != 0 {
		t.Error("saving without a new token must clear the old headers")
	}
}

func TestEditServerChecksOwnerAndTransportBeforeProbing(t *testing.T) {
	st, ts := newLinkUI(t, "https://idp/token")
	alice := login(t, ts, testAlice, linkPw)
	cmd := &store.UserUpstream{ID: "us_cmd", UserID: linkAdminID, Name: "local", Command: []string{"runner"}}
	if err := st.CreateUserUpstream(t.Context(), cmd); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(portalBody(t, ts, alice), editURLPath) {
		t.Error("configured and command servers must not offer URL editing")
	}
	var calls atomic.Int32
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(dst.Close)
	for _, id := range []string{ownServer(t, st, testEcho), cmd.ID, garmin, ""} {
		form := url.Values{"id": {id}, urlField: {dst.URL}}
		if code, _ := postForm(t, ts, alice, editURLPath, form); code != http.StatusNotFound {
			t.Errorf("server %q: status %d", id, code)
		}
	}
	if calls.Load() != 0 {
		t.Error("probed before checking server access")
	}
}

// An edit moves saved grants, but a stale form cannot grant a new session.
func TestEditServerURLKeepsPermissions(t *testing.T) {
	e := newRuleUI(t)
	old := &store.UserUpstream{ID: ownLamp, Name: lamp, UserID: "u_" + testAlice, URL: toolsUpstream(t)}
	if err := e.st.CreateUserUpstream(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	cfg := old.Config()
	scope := store.Scope{Server: lamp, Provider: cfg.Provider()}
	session := e.sessionForm(e.ui.sessionValue(scope))
	e.post("authorize", authorize, session, http.StatusSeeOther)
	form := e.form(scopeSelected, aliceKey)
	form.Set(toolField, e.ui.toolValue(store.ToolTarget{Server: lamp, Provider: scope.Provider, Tool: lampTool}))
	e.post("whitelist", whitelistPath, form, http.StatusSeeOther)

	edit := url.Values{"id": {old.ID}, urlField: {old.URL}}
	e.post("same address", editURLPath, edit, http.StatusBadRequest)
	edit.Set(urlField, toolsUpstream(t))
	e.post("replace", editURLPath, edit, http.StatusSeeOther)
	e.post("renew old session", authorize, session, http.StatusBadRequest)
	if strings.Contains(e.page(""), `data-testid="rule-stale"`) {
		t.Error("the same tool is marked unavailable after the move")
	}
	body := portalBody(t, e.ts, e.alice)
	if !strings.Contains(body, "lamp authorized until") || strings.Contains(body, "not used: the server changed") {
		t.Error("the session no longer covers the server")
	}
}

func TestEditServerRejectsInvalidURLsWithoutLoggingSecrets(t *testing.T) {
	st, ts, logs := newSummaryUI(t, "https://configured.example")
	user := seedUser(t, st, testAlice, linkPw)
	cookie := login(t, ts, testAlice, linkPw)
	old := &store.UserUpstream{ID: "us_edit", UserID: user.ID, Name: mineServer, URL: "https://old.example/mcp"}
	if err := st.CreateUserUpstream(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"", "file:///" + marker, "https://bad host/" + marker} {
		form := url.Values{"id": {old.ID}, urlField: {address}}
		code, body := postForm(t, ts, cookie, editURLPath, form)
		if code != http.StatusBadRequest || !strings.Contains(body, "Enter the URL") {
			t.Errorf("expected a URL validation error, got status %d", code)
		}
		wantNoMarker(t, "refused edit", body)
		wantNoMarker(t, "logs", logs.String())
	}
}

func TestEditServerLogsOnlyTheScrubbedAddressOnSuccess(t *testing.T) {
	st, ts, logs := newSummaryUI(t, "https://configured.example")
	user := seedUser(t, st, testAlice, linkPw)
	cookie := login(t, ts, testAlice, linkPw)
	old := &store.UserUpstream{ID: "us_log", UserID: user.ID, Name: mineServer, URL: markedURL("https://old.example")}
	if err := st.CreateUserUpstream(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	base := mcpUpstream(t, marker)
	form := url.Values{"id": {old.ID}, urlField: {base + "/" + marker + "?token=" + marker}}
	if code, _ := postForm(t, ts, cookie, editURLPath, form); code != http.StatusBadRequest {
		t.Fatalf("missing token: status %d", code)
	}
	const event = "own upstream URL changed"
	if strings.Contains(logs.String(), event) {
		t.Error("a failed edit was logged as a change")
	}
	form.Set(bearerField, marker)
	if code, _ := postForm(t, ts, cookie, editURLPath, form); code != http.StatusSeeOther {
		t.Fatalf("edit: status %d", code)
	}
	wantNoMarker(t, "service log", logs.String())
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, event) && strings.Contains(line, `"user":"alice"`) &&
			strings.Contains(line, `"upstream":"mine"`) && strings.Contains(line, `"url":"`+base+`/…"`) &&
			strings.Contains(line, `"preserved_credentials":false`) {
			return
		}
	}
	t.Error("missing log entry with user, server and scrubbed address")
}

func TestEditReportsUnauthorizedWithoutEchoingTheServer(t *testing.T) {
	st, ts := newLinkUI(t, "https://idp/token")
	bob := login(t, ts, testBob, linkPw)
	old := savedBearerServer(t, st)
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, marker, http.StatusUnauthorized)
	}))
	t.Cleanup(dst.Close)
	form := url.Values{"id": {old.ID}, urlField: {dst.URL}}
	code, body := postForm(t, ts, bob, editURLPath, form)
	wantNoMarker(t, "authentication error", body)
	if code != http.StatusBadRequest || !strings.Contains(body, "HTTP 401") || len(invalidControls(body)) != 1 {
		t.Errorf("missing authentication guidance for a refused edit, got status %d", code)
	}
}

func TestReopenEditURLReturnsToServers(t *testing.T) {
	_, ts := newLinkUI(t, "https://idp/token")
	resp, err := noRedirectClient().Get(ts.URL + editURLPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/#servers" {
		t.Errorf("expected a redirect to the server list, got status %d", resp.StatusCode)
	}
}
