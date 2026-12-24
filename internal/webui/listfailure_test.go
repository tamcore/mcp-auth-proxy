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
	refuse := func(contentType string, status int, body func(id string) string) store.UserUpstream {
		return store.UserUpstream{URL: listRefuser(t, func(w http.ResponseWriter, id string) {
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body(id))
		})}
	}
	text := func(string) string { return marker }
	const appJSON = "application/json"
	for want, own := range map[string]store.UserUpstream{
		"list tools: it answered with RPC error -32050": refuse(appJSON, http.StatusOK, func(id string) string {
			return `{"jsonrpc":"2.0","id":` + id + `,"error":{"code":-32050,"message":"plain ` + marker + `"}}`
		}),
		"list tools: it answered 502 Bad Gateway":     refuse("text/plain", http.StatusBadGateway, text),
		"list tools: its answer is not valid":         refuse("text/"+marker, http.StatusOK, text),
		"connect: its program could not be started":   {Command: []string{"/opt/" + marker + "/missing", marker}},
		"connect: its program could not be started: ": {Command: []string{marker}},
	} {
		want = strings.TrimSuffix(want, ": ")
		st, ts, logs := newSummaryUI(t, "")
		user := seedUser(t, st, testAlice, linkPw)
		if _, err := st.DB().ExecContext(t.Context(), `UPDATE users SET admin = 1`); err != nil { // may have commands
			t.Fatal(err)
		}
		cookie := login(t, ts, testAlice, linkPw)
		own.ID, own.UserID, own.Name, own.CreatedAt = "uu_1", user.ID, "own", time.Now()
		if err := st.CreateUserUpstream(t.Context(), &own); err != nil {
			t.Fatal(err)
		}
		logs.Reset()
		code, body := bodyOf(t, ts, cookie, "/portal/upstream/tools?name=own")
		if code != http.StatusBadGateway || !strings.Contains(body, "Could not reach own.") {
			t.Errorf("%s: status %d", want, code)
		}
		wantNoMarker(t, want+": the answer", body)
		wantNoMarker(t, want+": the log", logs.String())
		if !strings.Contains(logs.String(), `"error":"upstream own: `+want+`"`) {
			t.Errorf("the log does not say %q: %s", want, logs)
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
