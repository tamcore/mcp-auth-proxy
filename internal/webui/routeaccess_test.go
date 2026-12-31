package webui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func request(t *testing.T, ts *httptest.Server, cookie *http.Cookie,
	method, path string, form url.Values) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, ts.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp
}

func TestSignedOutRequestsReachNoPortalRoute(t *testing.T) {
	_, ts := newTestUI(t)
	for _, route := range []string{
		"GET /", "GET /portal/audit", "POST /portal/audit",
		"GET /portal/pending", "GET /portal/upstream/tools", "GET /portal/upstream/callback",
		"GET /settings", "GET /admin", "POST /admin/disable", "POST /admin/invite", "POST /settings/password",
		"POST /settings/passkeys/begin", "POST /settings/passkeys/confirm",
		"POST /settings/passkeys/finish", "POST /settings/passkeys/delete",
		"POST /portal/key", "POST /portal/key/revoke", "POST /portal/key/upstreams", "POST /portal/key/ttl",
		"POST /portal/key/networks", "POST /portal/key/delete", "POST /portal/key/end-session",
		"POST /portal/key/authorize", "POST /portal/upstream", "POST /portal/upstream/delete",
		"POST " + editURLPath,
		"POST /portal/upstream/link", "POST /portal/upstream/unlink", "POST /portal/notify",
		"GET /portal/whitelist", "POST /portal/whitelist", "POST /portal/whitelist/delete", "POST /portal/pending/c1/allow",
		"POST /portal/pending/c1/approve",
		"POST /portal/pending/c1/approve-all", "POST " + schedulePath, "POST " + schedulePath + "/delete",
		"POST /portal/notify/delete", "POST /portal/push/subscribe", "POST /portal/push/delete",
	} {
		method, path, _ := strings.Cut(route, " ")
		resp := request(t, ts, nil, method, path, nil)
		toLogin := resp.StatusCode == http.StatusFound && strings.HasPrefix(resp.Header.Get("Location"), "/login")
		if !toLogin && resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: status %d to %q", route, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}

func TestAnotherUsersKeyAndServerAreNotFound(t *testing.T) {
	st, ts := newTestUI(t)
	owner := seedUser(t, st, "owner", linkPw)
	seedUser(t, st, testAlice, linkPw)
	key := &store.Key{ID: "k_other", Kind: store.KeyKindStatic, Label: "l", SecretHash: "h",
		Upstreams: []string{testEcho}, CreatedAt: time.Now().UTC(), UserID: &owner.ID}
	if err := st.CreateKey(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	own := &store.UserUpstream{ID: "us_other", UserID: owner.ID, Name: "mine", URL: "https://mcp.example/1"}
	if err := st.CreateUserUpstream(t.Context(), own); err != nil {
		t.Fatal(err)
	}
	cookie := login(t, ts, testAlice, linkPw)
	for path, id := range map[string]string{
		"/portal/key/upstreams": key.ID, "/portal/key/ttl": key.ID,
		"/portal/key/networks": key.ID, "/portal/key/end-session": key.ID,
		"/portal/key/authorize": key.ID,
	} {
		resp := request(t, ts, cookie, http.MethodPost, path, url.Values{"id": {id}})
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", path, resp.StatusCode)
		}
	}
	for path, id := range map[string]string{
		"/portal/key/revoke": key.ID, deleteKeyPath: key.ID, deleteServerPath: own.ID,
	} {
		for _, id := range []string{id, "unknown"} {
			resp := request(t, ts, cookie, http.MethodPost, path, url.Values{"id": {id}})
			if to := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || to != "/" {
				t.Errorf("%s with ID %s: status %d to %q, want the list", path, id, resp.StatusCode, to)
			}
		}
	}
	got, err := st.KeyByID(t.Context(), key.ID)
	if err != nil || got.Revoked() || len(got.Upstreams) != 1 {
		t.Errorf("the key changed: %+v, %v", got, err)
	}
	if servers, err := st.ListUserUpstreams(t.Context(), owner.ID); err != nil || len(servers) != 1 {
		t.Errorf("the server changed: %d left, %v", len(servers), err)
	}
}
