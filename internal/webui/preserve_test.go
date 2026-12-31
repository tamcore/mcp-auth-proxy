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

const preserveChoice = "preserve_credentials"

func savedBearerServer(t *testing.T, st *store.Store) *store.UserUpstream {
	t.Helper()
	old := &store.UserUpstream{
		ID: "us_bearer", UserID: linkUserID, Name: mineServer, URL: "https://old.example/mcp",
		Headers: map[string]string{authHeader: "Bearer " + marker, "X-Other": "unrelated"},
	}
	if err := st.CreateUserUpstream(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	return old
}

func TestEditPreservesOnlyTheChosenBearer(t *testing.T) {
	st, ts := newLinkUI(t, "https://idp/token")
	old := savedBearerServer(t, st)
	bob := login(t, ts, testBob, linkPw)
	body := portalBody(t, ts, bob)
	wantNoMarker(t, "edit form", body)
	if !strings.Contains(body, "Preserve credentials") {
		t.Error("missing opt-in for the saved token")
	}

	form := url.Values{"id": {old.ID}, urlField: {mcpUpstream(t, marker)}, preserveChoice: {"1"}, currentField: {linkPw}}
	if code, _ := postForm(t, ts, bob, editURLPath, form); code != http.StatusSeeOther {
		t.Fatalf("the new server requires the saved bearer, got status %d", code)
	}
	got := bobsOnlyServer(t, st)
	if got.URL != form.Get(urlField) || got.ID == old.ID || len(got.Headers) != 1 ||
		got.Headers[authHeader] != old.Headers[authHeader] {
		t.Fatal("expected a fresh ID, the new URL and only the saved bearer")
	}
	wantNoMarker(t, "portal after saving", portalBody(t, ts, bob))
	if code, _ := postForm(t, ts, bob, editURLPath, form); code != http.StatusNotFound {
		t.Fatalf("stale preserve request: status %d", code)
	}
}

func TestFailedPreserveRequiresFreshConsent(t *testing.T) {
	st, ts := newLinkUI(t, "https://idp/token")
	old := savedBearerServer(t, st)
	bob := login(t, ts, testBob, linkPw)
	var seen atomic.Int32
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Other") != "" {
			t.Error("forwarded an unrelated header")
		}
		if r.Header.Get(authHeader) == old.Headers[authHeader] {
			seen.Add(1)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(dst.Close)
	form := url.Values{"id": {old.ID}, urlField: {dst.URL}, preserveChoice: {"1"}, currentField: {linkPw}}
	code, body := postForm(t, ts, bob, editURLPath, form)
	wantNoMarker(t, "failed probe", body)
	if strings.Contains(body, linkPw) {
		t.Fatal("a refused probe showed the current password")
	}
	if code != http.StatusBadRequest || seen.Load() == 0 {
		t.Fatalf("expected a refused authenticated probe, status %d", code)
	}
	seen.Store(0)
	form.Del(preserveChoice)
	form.Del(currentField)
	code, _ = postForm(t, ts, bob, editURLPath+"?preserve_credentials=1", form)
	if code != http.StatusBadRequest || seen.Load() != 0 {
		t.Error("a retry without explicit form consent sent the saved bearer")
	}
	got := bobsOnlyServer(t, st)
	if got.ID != old.ID || got.URL != old.URL || got.Headers[authHeader] != old.Headers[authHeader] {
		t.Error("failure changed the saved server")
	}
}

func TestPreserveRejectsInvalidChoicesBeforeProbing(t *testing.T) {
	st, ts := newLinkUI(t, "https://idp/token")
	bob := login(t, ts, testBob, linkPw)
	plain := ownServer(t, st, testEcho)
	if strings.Contains(portalBody(t, ts, bob), "Preserve credentials") {
		t.Error("offered preservation without a token")
	}
	old := savedBearerServer(t, st)
	var calls atomic.Int32
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(dst.Close)
	for _, f := range []url.Values{
		{"id": {plain}, preserveChoice: {"1"}},
		{"id": {old.ID}, preserveChoice: {"1"}, bearerField: {marker}},
		{"id": {old.ID}, preserveChoice: {"0", "1"}},
		{"id": {old.ID}, preserveChoice: {"1 "}},
	} {
		f.Set(urlField, dst.URL)
		f.Set(currentField, linkPw)
		code, body := postForm(t, ts, bob, editURLPath, f)
		wantNoMarker(t, "invalid options", body)
		if code != http.StatusBadRequest || len(invalidControls(body)) != 1 {
			t.Errorf("expected a field error, status %d", code)
		}
	}
	alice := login(t, ts, testAlice, linkPw)
	form := url.Values{"id": {old.ID}, urlField: {dst.URL}, preserveChoice: {"1"}, currentField: {linkPw}}
	if code, _ := postForm(t, ts, alice, editURLPath, form); code != http.StatusNotFound {
		t.Errorf("other owner: status %d", code)
	}
	if calls.Load() != 0 {
		t.Error("an invalid selection reached the address")
	}
}

func TestPreserveConfirmsPasswordBeforeAnyRequest(t *testing.T) {
	st, ts := newLinkUI(t, "https://idp/token")
	old := savedBearerServer(t, st)
	bob := login(t, ts, testBob, linkPw)
	var calls atomic.Int32
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(dst.Close)
	form := url.Values{"id": {old.ID}, urlField: {dst.URL}, preserveChoice: {"1"}}
	code, body := postForm(t, ts, bob, editURLPath+"?current="+linkPw, form)
	if code != http.StatusBadRequest || !strings.Contains(body, "current password") {
		t.Errorf("missing password: status %d, want a password prompt", code)
	}
	for range maxFailedLogins {
		form.Set(currentField, marker)
		code, body = postForm(t, ts, bob, editURLPath, form)
		wantNoMarker(t, "wrong password", body)
		if code != http.StatusBadRequest || !strings.Contains(body, "current password is wrong") {
			t.Fatalf("wrong password: status %d", code)
		}
	}
	form.Set(currentField, linkPw)
	code, body = postForm(t, ts, bob, editURLPath, form)
	if code != http.StatusTooManyRequests || strings.Contains(body, linkPw) {
		t.Errorf("expected a limited confirmation with no password, status %d", code)
	}
	if calls.Load() != 0 || bobsOnlyServer(t, st).ID != old.ID {
		t.Error("unconfirmed credentials reached a destination or changed the saved server")
	}
}

func TestPreserveLogsOnlyScrubbedDestinationAndChoice(t *testing.T) {
	st, ts, logs := newSummaryUI(t, "https://configured.example")
	user := seedUser(t, st, testAlice, linkPw)
	alice := login(t, ts, testAlice, linkPw)
	old := &store.UserUpstream{ID: "us_log", UserID: user.ID, Name: mineServer, URL: "https://old.example",
		Headers: map[string]string{authHeader: "Bearer " + marker}}
	if err := st.CreateUserUpstream(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"id": {old.ID}, preserveChoice: {"1"}, currentField: {linkPw}}
	for _, tc := range []struct {
		bearer, event string
		status        int
	}{
		{"different", "own upstream check failed", http.StatusBadRequest},
		{marker, "own upstream URL changed", http.StatusSeeOther},
	} {
		base := mcpUpstream(t, tc.bearer)
		form.Set(urlField, base+"/"+marker+"?key="+marker)
		code, body := postForm(t, ts, alice, editURLPath, form)
		wantNoMarker(t, "response", body)
		wantNoMarker(t, "service log", logs.String())
		if code != tc.status || strings.Contains(logs.String(), linkPw) {
			t.Fatalf("unexpected status or password in the log, status %d", code)
		}
		found := false
		for _, line := range strings.Split(logs.String(), "\n") {
			if strings.Contains(line, tc.event) && strings.Contains(line, `"url":"`+base+`/…"`) &&
				strings.Contains(line, `"preserved_credentials":true`) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s is missing the scrubbed destination or the preservation flag", tc.event)
		}
	}
}
