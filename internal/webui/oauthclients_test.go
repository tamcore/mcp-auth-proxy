package webui

import (
	"bytes"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	vibeName     = "Vibe"
	vibeID       = "vibe"
	vibeRedirect = "http://127.0.0.1:47823/callback"
)

func TestClientForms(t *testing.T) {
	st, ts, _, ui := newTestWebUI(t)
	var log bytes.Buffer
	ui.logger = slog.New(slog.NewJSONHandler(&log, nil))
	seedUser(t, st, testAlice, linkPw)
	if _, err := st.EnsureConfigUsers(t.Context(), []string{testAlice}, []string{testAlice}, time.Now()); err != nil {
		t.Fatal(err)
	}
	admin := login(t, ts, testAlice, linkPw)
	page := getBody(t, ts, admin, clientsPath)
	form := url.Values{clientIDField: {vibeID}, nameField: {"<b>Vibe</b>"}, redirectsField: {vibeRedirect},
		submissionField: {submissionRE.FindStringSubmatch(page)[1]}}
	post := func(path string, want int) {
		t.Helper()
		if code, _ := postForm(t, ts, admin, clientsPath+path, form); code != want {
			t.Fatalf("POST %s: %d want %d", path, code, want)
		}
	}
	post("", http.StatusSeeOther)
	post("", http.StatusConflict)
	if body := getBody(t, ts, admin, "/"); !strings.Contains(body, "&lt;b&gt;Vibe&lt;/b&gt;") {
		t.Fatal("missing escaped portal client")
	}
	c, err := st.OAuthClientByID(t.Context(), vibeID)
	if err != nil {
		t.Fatal(err)
	}
	form.Set(clientRevisionField, c.PortalRevision)
	form.Set(nameField, "Renamed")
	post("/edit", http.StatusSeeOther)
	post("/edit", http.StatusConflict)
	post("/delete", http.StatusConflict)
	c, err = st.OAuthClientByID(t.Context(), vibeID)
	if err != nil || c.Name != "Renamed" {
		t.Fatalf("client: %v %v", c, err)
	}
	form.Set(clientRevisionField, c.PortalRevision)
	post("/delete", http.StatusSeeOther)
	assertClientAudit(t, st, getBody(t, ts, admin, auditPath), log.String())
	seedUser(t, st, testBob, linkPw)
	if body := getBody(t, ts, login(t, ts, testBob, linkPw), auditPath); strings.Contains(body, "OAuth client created") {
		t.Error("another user saw the admin's registration")
	}
}

func assertClientAudit(t *testing.T, st *store.Store, page, log string) {
	t.Helper()
	for _, action := range []string{"created", "edited", "deleted"} {
		if !strings.Contains(log, "OAuth client "+action) || strings.Count(page, "OAuth client "+action) != 1 {
			t.Errorf("missing or duplicate client audit for %s", action)
		}
	}
	if strings.Contains(log+page, vibeRedirect) || strings.Contains(page, "Renamed") ||
		strings.Count(html.UnescapeString(page), `{"client_id":"vibe"}`) != 3 {
		t.Error("expected only the client ID for each successful change")
	}
	opts, err := st.AuditOptionsForUser(t.Context(), userID(t, st, testAlice), time.Time{})
	if err != nil || len(opts.Tools)+len(opts.Keys) != 0 {
		t.Fatalf("admin changes in tool filters: %v %v", opts, err)
	}
	stats, err := st.ActivityStats(t.Context(), time.Now(), time.Time{})
	if err != nil || stats.Total.ToolCalls != 0 {
		t.Fatalf("admin changes counted as tool calls: %v %v", stats, err)
	}
}

func TestClientPortalAuditDisabled(t *testing.T) {
	st, ts := newTestUI(t, func(c *config.Config) { c.Audit.Enabled = false })
	u := seedUser(t, st, testAlice, linkPw)
	if _, err := st.EnsureConfigUsers(t.Context(), []string{testAlice}, []string{testAlice}, time.Now()); err != nil {
		t.Fatal(err)
	}
	form := url.Values{clientIDField: {vibeID}, nameField: {vibeName}, redirectsField: {vibeRedirect}}
	if code, _ := postForm(t, ts, login(t, ts, testAlice, linkPw), clientsPath, form); code != http.StatusSeeOther {
		t.Fatalf("create client: %d", code)
	}
	if entries, err := st.ListAuditForUser(t.Context(), u.ID, store.AuditQuery{}); err != nil || len(entries) != 0 {
		t.Fatalf("audit disabled: %v %v", entries, err)
	}
}

func TestAdminOnlyClientRegistration(t *testing.T) {
	st, ts, admin := newAdminUI(t)
	seedUser(t, st, "other", linkPw)
	user := login(t, ts, "other", linkPw)
	if err := st.UpsertOAuthClient(t.Context(), &store.OAuthClient{ClientID: vibeID, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, cookie := range []*http.Cookie{nil, user} {
		if resp := request(t, ts, cookie, http.MethodGet, clientsPath, nil); resp.StatusCode != http.StatusFound {
			t.Fatalf("GET: %d", resp.StatusCode)
		}
		for _, suffix := range []string{"", "/edit", "/delete"} {
			if code, _ := postForm(t, ts, cookie, clientsPath+suffix, nil); code != http.StatusFound {
				t.Fatalf("POST %s: %d", suffix, code)
			}
		}
	}
	if page := getBody(t, ts, admin, clientsPath); !strings.Contains(page, "Managed in config") {
		t.Fatal("missing config client")
	}
	for _, suffix := range []string{"", "/edit", "/delete"} {
		form := url.Values{clientIDField: {vibeID}, nameField: {vibeName}, redirectsField: {vibeRedirect}}
		if code, _ := postForm(t, ts, admin, clientsPath+suffix, form); code != http.StatusConflict {
			t.Fatalf("config client POST %s: %d", suffix, code)
		}
	}
}

func TestClientValidation(t *testing.T) {
	st, ts, cookie := newAdminUI(t)
	for field, values := range map[string][]string{
		clientIDField: {"", "a b", strings.Repeat("a", 129)},
		nameField:     {"", "\u202eCLI", strings.Repeat("a", 101)},
		redirectsField: {"", "http://example.org/", "http://127.0.0.1.evil/", "http://localhost.evil/",
			"http://localhost./", "http://[localhost]/", "http://evil.localhost/", "javascript:alert(1)",
			"https://example.org/#", "https://user@example.org", "https://", "https://*.example.org/",
			"https://example.org:90000", vibeRedirect + "\nhttp://[::]/"},
	} {
		for _, v := range values {
			form := url.Values{clientIDField: {vibeID}, nameField: {vibeName}, redirectsField: {vibeRedirect}}
			form.Set(field, v)
			code, page := postForm(t, ts, cookie, clientsPath, form)
			if code != http.StatusBadRequest || !strings.Contains(page, `aria-invalid="true"`) {
				t.Fatalf("%s=%q: %d", field, v, code)
			}
		}
	}
	if clients, err := st.ListOAuthClients(t.Context()); err != nil || len(clients) != 0 {
		t.Fatal("stored invalid input")
	}
	for _, address := range []string{"http://[::1]:47823/cb", vibeRedirect, "https://example.org/cb?tenant=x",
		"http://localhost:47823/cb", "http://localhost/cb"} {
		if !validClientRedirect(address) {
			t.Errorf("rejected %q", address)
		}
	}
}

func TestClientRejectsMalformedRedirectQueries(t *testing.T) {
	st, ts, admin := newAdminUI(t)
	form := url.Values{clientIDField: {vibeID}, nameField: {vibeName}, redirectsField: {vibeRedirect}}
	for _, path := range []string{clientsPath, clientsPath + "/edit"} {
		if path != clientsPath {
			if code, _ := postForm(t, ts, admin, clientsPath, form); code != http.StatusSeeOther {
				t.Fatalf("create client: %d", code)
			}
			client, err := st.OAuthClientByID(t.Context(), vibeID)
			if err != nil {
				t.Fatal(err)
			}
			form.Set(clientRevisionField, client.PortalRevision)
		}
		for _, query := range []string{"tenant=%zz", "tenant=alpha;group=blue"} {
			form.Set(redirectsField, vibeRedirect+"?"+query)
			if code, _ := postForm(t, ts, admin, path, form); code != http.StatusBadRequest {
				t.Errorf("POST %s with query %q: got %d", path, query, code)
			}
		}
		form.Set(redirectsField, vibeRedirect)
	}
}
