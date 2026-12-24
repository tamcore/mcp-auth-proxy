package webui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// listRefuser is an MCP server that starts normally and refuses tools/list.
func listRefuser(t *testing.T, refuse func(w http.ResponseWriter, id string)) string {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		_, rest, hasID := strings.Cut(body, `"id":`)
		id := rest[:max(0, strings.IndexAny(rest, ",}"))]
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(body, `"tools/list"`):
			refuse(w, id)
		case strings.Contains(body, `"initialize"`):
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+id+`,"result":{"protocolVersion":"2025-06-18",`+
				`"capabilities":{"tools":{}},"serverInfo":{"name":"up","version":"1"}}}`)
		case hasID || r.Method == http.MethodGet:
			w.WriteHeader(http.StatusMethodNotAllowed)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	t.Cleanup(ts.Close)
	return ts.URL
}

func TestFailedToolListRepeatsNoServerText(t *testing.T) {
	for name, tc := range map[string]struct {
		refuse func(w http.ResponseWriter, id string)
		log    string
	}{
		"RPC error": {func(w http.ResponseWriter, id string) {
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+id+`,"error":{"code":-32050,"message":"plain `+marker+`"}}`)
		}, "RPC error -32050"},
		"HTTP error": {func(w http.ResponseWriter, _ string) { http.Error(w, marker, http.StatusBadGateway) }, "Bad Gateway"},
	} {
		st, ts, logs := newSummaryUI(t, "")
		seedUser(t, st, testAlice, linkPw)
		cookie := login(t, ts, testAlice, linkPw)
		user, err := st.UserByName(t.Context(), testAlice)
		if err != nil {
			t.Fatal(err)
		}
		own := &store.UserUpstream{ID: "uu_1", UserID: user.ID, Name: "own", URL: listRefuser(t, tc.refuse),
			CreatedAt: time.Now()}
		if err := st.CreateUserUpstream(t.Context(), own); err != nil {
			t.Fatal(err)
		}
		logs.Reset()
		code, body := bodyOf(t, ts, cookie, "/portal/upstream/tools?name=own")
		if code != http.StatusBadGateway || !strings.Contains(body, "Could not reach own.") {
			t.Errorf("%s: status %d", name, code)
		}
		wantNoMarker(t, name+": the answer", body)
		wantNoMarker(t, name+": the log", logs.String())
		if !strings.Contains(logs.String(), tc.log) || !strings.Contains(logs.String(), `"upstream":"own"`) {
			t.Errorf("%s: the log lacks the server or %q", name, tc.log)
		}
	}
}

func TestSavedPushTargetIsLoggedWithoutItsPath(t *testing.T) {
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"healthy":true}`)
	}))
	t.Cleanup(ntfy.Close)
	st, ts, logs := newSummaryUI(t, "")
	seedUser(t, st, testAlice, linkPw)
	cookie := login(t, ts, testAlice, linkPw)
	user, err := st.UserByName(t.Context(), testAlice)
	if err != nil {
		t.Fatal(err)
	}
	target := ntfy.URL + "/" + marker
	form := url.Values{urlField: {target}, topicField: {"t"}, tokenModeField: {tokenReplace}, tokenField: {"tk"}}
	if code, _ := postForm(t, ts, cookie, "/portal/notify", form); code != http.StatusSeeOther && code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if saved, err := st.GetUserNotify(t.Context(), user.ID); err != nil || saved.URL != target {
		t.Errorf("the saved address changed: %v", err)
	}
	wantNoMarker(t, "the log", logs.String())
	if !strings.Contains(logs.String(), `"push target saved"`) || !strings.Contains(logs.String(), ntfy.URL) {
		t.Error("the log lacks the saved server")
	}
	if _, body := bodyOf(t, ts, cookie, "/settings"); !strings.Contains(body, target) {
		t.Error("the owner cannot see the address to edit it")
	}
}
