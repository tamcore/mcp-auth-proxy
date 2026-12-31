package ui

import (
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func render(t *testing.T, r *Renderer, name string, p Page) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	r.Render(rec, http.StatusOK, name, p)
	if got := rec.Header().Get("Cache-Control"); got != "no-store" && rec.Code == http.StatusOK {
		t.Errorf("%s: Cache-Control %q, want no-store", name, got)
	}
	return rec.Code, rec.Body.String()
}

const testUser = "alice"

var externalRef = regexp.MustCompile(`<(link|script|img)[^>]*(src|href)="(https?:)?//`)

func TestEveryPageRendersSelfContained(t *testing.T) {
	r := New(nil)
	resp := "ok"
	alice := &User{Name: testUser}
	admin := &User{Name: testUser, Admin: true}
	pages := map[string]Page{
		"login":  {Data: LoginData{Next: "/"}},
		"invite": {Data: InviteData{Token: "abc", Error: "bad"}},
		"portal": {User: alice, Data: PortalData{
			NewToken: "mak_x", MCPEndpoint: "http://p/mcp", MCPURL: "http://p/mcp/mak_x",
			Servers: []Server{{Name: "echo", Kind: "own", ID: "us_1"}},
			Keys:    []Key{{ID: "k_1", Label: "l"}},
		}},
		"audit": {User: alice, Data: AuditData{Entries: []*store.AuditEntry{
			{CreatedAt: time.Unix(0, 0).UTC(), ToolName: "echo__echo", Response: &resp},
		}}},
		"admin": {User: admin, Data: AdminData{
			Invite: "http://p/invite/x",
			Users:  []*store.User{{ID: "u1", Username: "bob"}},
		}},
		"consent": {Data: ConsentData{Client: "Claude", ClientID: "claude"}},
		"settings": {User: alice, Data: SettingsData{PasskeysEnabled: true, NotifyURL: "https://ntfy.sh",
			Passkeys: []PasskeyView{{ID: "AQID", Name: "laptop", Created: time.Unix(0, 0).UTC()}}}},
		"whitelist": {User: alice, Data: WhitelistData{Rules: []Rule{{ID: "r_1", Name: "digest"}},
			Editor: &RuleEditor{Servers: []RuleServer{{Name: "files", Tools: []RuleTool{{Name: "read"}}}}}}},
		"result": {Data: ResultData{Tone: ToneOK, Heading: "Approved", Message: "m"}},
	}
	for name, p := range pages {
		code, body := render(t, r, name, p)
		if code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", name, code, body)
		}
		if !strings.Contains(body, `href="/static/app.css?v=`) || !strings.Contains(body, `src="/static/app.js?v=`) ||
			!strings.Contains(body, `rel="manifest" href="/static/manifest.json?v=`) {
			t.Fatalf("%s: same-origin assets missing", name)
		}
		if externalRef.MatchString(body) {
			t.Fatalf("%s: page fetches an external resource", name)
		}
	}
	_, audit := render(t, r, "audit", pages["audit"])
	if !strings.Contains(audit, "1970-01-01 00:00:00") || !strings.Contains(audit, ">ok<") {
		t.Fatal("audit row not rendered")
	}
}

func TestPortalClientSetupOnlyWithNewToken(t *testing.T) {
	r := New(nil)
	data := PortalData{MCPEndpoint: "https://proxy.example/mcp"}
	page := func() string {
		_, body := render(t, r, "portal", Page{User: &User{Name: testUser}, Data: data})
		return html.UnescapeString(body)
	}
	before := page()
	data.NewToken = "mak_example"
	created := page()
	for client, setup := range map[string]string{
		"Vibe": `vibe mcp add mcp-auth-proxy --url 'https://proxy.example/mcp' --header "Authorization=Bearer mak_example"`,
		"Codex": `[mcp_servers.mcp-auth-proxy]
url = "https://proxy.example/mcp"
http_headers = { Authorization = "Bearer mak_example" }`,
	} {
		if !strings.Contains(created, `data-copy="`+setup+`"`) {
			t.Errorf("missing setup value for %s", client)
		}
		if strings.Contains(before, `aria-label="Copy `+client+`"`) {
			t.Errorf("offered %s setup without a new token", client)
		}
	}
}

// Firefox can ignore autocomplete="off" and fill a saved portal password
// into a token field when the URL is empty. Exercise all three rendered forms.
func TestAccessTokensDoNotRequestSavedPasswords(t *testing.T) {
	r := New(nil)
	input := regexp.MustCompile(`<input\b[^>]*\sname="(?:bearer|token)"[^>]*>`)
	check := func(page string, data any, want int) {
		t.Helper()
		_, body := render(t, r, page, Page{User: &User{Name: testUser}, Data: data})
		fields := input.FindAllString(body, -1)
		if len(fields) != want {
			t.Errorf("%s: found %d token fields, want %d", page, len(fields), want)
		}
		for _, field := range fields {
			if !strings.Contains(field, `autocomplete="new-password"`) {
				t.Errorf("%s: an access token field must use autocomplete=new-password", page)
			}
		}
	}
	check("portal", PortalData{
		Servers: []Server{{Name: "personal", ID: "us_edit", Kind: "own", CanEditURL: true, HasBearer: true}},
	}, 2)
	check("settings", SettingsData{}, 1)
}

func TestAdminLinkOnlyForAdmins(t *testing.T) {
	r := New(nil)
	_, plain := render(t, r, "portal", Page{User: &User{Name: "bob"}, Data: PortalData{}})
	if strings.Contains(plain, `href="/admin"`) {
		t.Fatal("non-admin sees admin link")
	}
	_, admin := render(t, r, "portal", Page{User: &User{Name: testUser, Admin: true}, Data: PortalData{}})
	if !strings.Contains(admin, `href="/admin"`) {
		t.Fatal("admin lacks admin link")
	}
}

func TestRenderEscapes(t *testing.T) {
	_, body := render(t, New(nil), "consent", Page{Data: ConsentData{Client: `<script>x</script>`}})
	if strings.Contains(body, "<script>x") {
		t.Fatal("client name not escaped")
	}
}

func TestRenderUnknownPage(t *testing.T) {
	code, _ := render(t, New(nil), "nope", Page{})
	if code != http.StatusInternalServerError {
		t.Fatalf("want 500, got %d", code)
	}
}

func TestStatic(t *testing.T) {
	srv := httptest.NewServer(New(nil).Static())
	defer srv.Close()
	const script = "javascript"
	for path, ctype := range map[string]string{"/static/app.css": "text/css", "/static/app.js": script,
		"/static/pending.js": script, "/static/whitelist.js": script, "/static/push.js": script,
		"/static/manifest.json": "application/json", "/static/icon-192.png": "image/png"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), ctype) {
			t.Fatalf("%s: %d %q", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		immutable := strings.Contains(resp.Header.Get("Cache-Control"), "immutable")
		if !immutable || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s: cache/nosniff headers missing", path)
		}
		if strings.Contains(string(body), "@import") || strings.Contains(string(body), "url(http") {
			t.Fatalf("%s: references external resources", path)
		}
	}
	resp, err := http.Get(srv.URL + "/static/missing.css")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown asset: %d", resp.StatusCode)
	}
}

func TestNavMarksCurrentSection(t *testing.T) {
	r := New(nil)
	user := &User{Name: testUser, Admin: true}
	for page, want := range map[string]string{
		"portal":    `href="/" aria-current="page"`,
		"whitelist": `href="/portal/whitelist" aria-current="page"`,
		"audit":     `href="/portal/audit" aria-current="page"`,
		"settings":  `href="/settings" aria-current="page"`,
		"admin":     `href="/admin" aria-current="page"`,
	} {
		_, body := render(t, r, page, Page{User: user, Data: map[string]any{}})
		if !strings.Contains(body, want) || strings.Count(body, `aria-current="page"`) != 1 {
			t.Fatalf("%s: want exactly one current link %q", page, want)
		}
	}
}

func TestManifestIconsAreServed(t *testing.T) {
	r := New(nil)
	var m struct {
		StartURL string `json:"start_url"`
		Display  string `json:"display"`
		Icons    []struct {
			Src string `json:"src"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(r.assets["manifest.json"].body, &m); err != nil {
		t.Fatal(err)
	}
	if m.StartURL != "/" || m.Display != "standalone" || len(m.Icons) == 0 {
		t.Fatalf("manifest: %+v", m)
	}
	for _, icon := range m.Icons {
		if _, ok := r.assets[strings.TrimPrefix(icon.Src, "/static/")]; !ok {
			t.Fatalf("manifest icon %s is not an embedded asset", icon.Src)
		}
	}
}

func TestRootAssetHandlers(t *testing.T) {
	r := New(nil)
	for name, tc := range map[string]struct {
		h      http.Handler
		ctype  string
		cache  string
		prefix string
	}{
		"sw.js":     {r.ServiceWorker(), "javascript", "no-cache", ""},
		"touchicon": {r.TouchIcon(), "image/png", "no-cache", "\x89PNG"},
	} {
		rec := httptest.NewRecorder()
		tc.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), tc.ctype) ||
			!strings.Contains(rec.Header().Get("Cache-Control"), tc.cache) || !strings.HasPrefix(rec.Body.String(), tc.prefix) {
			t.Fatalf("%s: %d %v", name, rec.Code, rec.Header())
		}
	}
}

func TestTimesCarryMachineReadableUTC(t *testing.T) {
	r := New(nil)
	at := time.Date(2026, 12, 23, 20, 51, 7, 0, time.UTC)
	_, portal := render(t, r, "portal", Page{User: &User{Name: testUser}, Data: PortalData{
		Keys: []Key{{ID: "k_1", Label: "l", LastUsed: &at}},
	}})
	if !strings.Contains(portal, `<time datetime="2026-12-23T20:51:07Z">2026-12-23 20:51 UTC</time>`) {
		t.Fatal("portal time lacks UTC fallback with datetime attribute")
	}
	_, audit := render(t, r, "audit", Page{User: &User{Name: testUser}, Data: AuditData{Entries: []*store.AuditEntry{
		{CreatedAt: at, ToolName: "echo__echo"},
	}}})
	if !strings.Contains(audit, `<time datetime="2026-12-23T20:51:07Z" data-seconds>2026-12-23 20:51:07 UTC</time>`) {
		t.Fatal("audit time lacks UTC fallback with datetime attribute")
	}
	_, admin := render(t, r, "admin", Page{User: &User{Name: testUser, Admin: true}, Data: AdminData{
		Total: store.ActivityStat{LastActive: &at},
	}})
	if !strings.Contains(admin, `data-testid="stat-last-active"><time datetime="2026-12-23T20:51:07Z">`) {
		t.Fatal("admin last-active stat escapes the time element")
	}
}

func TestPortalQuotesShellEndpoints(t *testing.T) {
	r := New(nil)
	for endpoint, want := range map[string]string{
		"http://[::1]:8080/mcp":   "'http://[::1]:8080/mcp'",
		"https://a'b.example/mcp": "'https://a'\\''b.example/mcp'",
	} {
		data := PortalData{MCPEndpoint: endpoint, NewToken: "mak_example"}
		_, body := render(t, r, "portal", Page{User: &User{Name: testUser}, Data: data})
		for _, prefix := range []string{
			"claude mcp add --transport http mcp-auth-proxy ",
			"vibe mcp add mcp-auth-proxy --url ",
		} {
			if !strings.Contains(html.UnescapeString(body), prefix+want+" --header") {
				t.Errorf("missing quoted endpoint in %s", prefix)
			}
		}
	}
}
