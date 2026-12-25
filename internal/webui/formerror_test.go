package webui

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestParseOwnServerNamesTheField(t *testing.T) {
	for name, tc := range map[string]struct {
		form  string
		admin bool
		field string
	}{
		"no name":             {"url=https://x/mcp", false, nameField},
		"nothing":             {"name=a", false, urlField},
		"nothing, admin":      {"name=a", true, urlField},
		"both":                {"name=a&url=https://x&command=c", true, commandField},
		"token without a URL": {"name=a&command=c&bearer=s", true, bearerField},
		"URL":                 {"name=a&url=https://x/mcp&bearer=s", false, ""},
		"command":             {"name=a&command=c+arg", true, ""},
	} {
		form, err := url.ParseQuery(tc.form)
		if err != nil {
			t.Fatal(err)
		}
		up, invalid := parseOwnServer(form, tc.admin)
		if tc.field == "" {
			if invalid != nil || up.Name != "a" {
				t.Errorf("%s: %+v, %+v", name, up, invalid)
			}
			continue
		}
		if invalid == nil || invalid.field != tc.field || strings.Contains(invalid.message, "=s") {
			t.Errorf("%s: %+v, want an error at %s", name, invalid, tc.field)
		}
	}
}

// refusedForms seeds an admin with a key and an own server, and logs in.
func refusedForms(t *testing.T) (*store.Store, *httptest.Server, *http.Cookie) {
	t.Helper()
	st, ts := newTestUI(t)
	user := seedUser(t, st, testAlice, linkPw)
	key := &store.Key{ID: formKey, Kind: store.KeyKindStatic, Label: "l", SecretHash: "h",
		Upstreams: []string{testEcho}, UserID: &user.ID}
	if err := st.CreateKey(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUserUpstream(t.Context(), &store.UserUpstream{ID: "us_1", UserID: user.ID, Name: takenName,
		URL: "https://mcp.example/own"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnsureConfigUsers(t.Context(), []string{testAlice}, []string{testAlice}, time.Now()); err != nil {
		t.Fatal(err)
	}
	return st, ts, login(t, ts, testAlice, linkPw)
}

const (
	formKey   = "k_form"
	takenName = "taken"
)

// wantUnchanged fails if a refused form changed the key, its session or the
// servers.
func wantUnchanged(t *testing.T, st *store.Store) {
	t.Helper()
	got, err := st.KeyByID(t.Context(), formKey)
	if err != nil || got.TTLSeconds != 0 || len(got.AllowedCIDRs)+len(got.TrustedCIDRs) != 0 ||
		!slices.Equal(got.Upstreams, []string{testEcho}) {
		t.Errorf("a refused form changed the key: %+v, %v", got, err)
	}
	if _, err := st.SessionFor(t.Context(), formKey, store.Scope{}, time.Now().UTC()); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a refused form gave the key a session: %v", err)
	}
	servers, err := st.ListUserUpstreams(t.Context(), *got.UserID)
	if err != nil || len(servers) != 1 || servers[0].URL != "https://mcp.example/own" {
		t.Errorf("a refused form changed the servers: %d, %v", len(servers), err)
	}
}

// invalidControls returns the inputs that the page marks as invalid. Buttons
// with autofocus, for example in a confirmation, do not count.
func invalidControls(body string) []string {
	return regexp.MustCompile(`<input [^>]*aria-invalid="true" aria-describedby="form-error" autofocus>`).
		FindAllString(body, -1)
}

func TestRefusedFormsKeepTheirInputAndChangeNothing(t *testing.T) {
	st, ts, cookie := refusedForms(t)
	for name, tc := range map[string]struct {
		path    string
		form    url.Values
		control string // part of the invalid input
		want    string // the value of another field
	}{
		"session length": {"/portal/key/ttl", url.Values{ttlField: {"30s"}}, `name="ttl" value="30s"`, ""},
		"networks": {"/portal/key/networks", url.Values{allowedField: {"10.0.0.0/8"}, trustedField: {"laptop"}},
			`name="trusted" value="laptop"`, `value="10.0.0.0/8"`},
		"one-off": {"/portal/key/authorize", url.Values{"one_off": {"1"}, fieldFor: {"30s"}},
			`name="for" value="30s"`, ""},
		"server": {"/portal/upstream", url.Values{nameField: {takenName}, urlField: {"https://mcp.example/api/mcp"}},
			`name="name" value="taken"`, `value="https://mcp.example/api/mcp"`},
	} {
		tc.form.Set("id", formKey)
		code, body := postForm(t, ts, cookie, tc.path, tc.form)
		controls := invalidControls(body)
		if code != http.StatusBadRequest || len(controls) != 1 || !strings.Contains(controls[0], tc.control) {
			t.Errorf("%s: status %d, invalid inputs %q, want one with %s", name, code, controls, tc.control)
		}
		if !strings.Contains(body, `id="form-error"`) || !strings.Contains(body, tc.want) {
			t.Errorf("%s: the page has no error text or lost %s", name, tc.want)
		}
	}
	code, body := postForm(t, ts, cookie, "/portal/key/upstreams", url.Values{"id": {formKey}, upstreamField: {"gone"}})
	if code != http.StatusBadRequest || !strings.Contains(body, `role="alert" tabindex="-1" autofocus>upstream`) {
		t.Errorf("servers: status %d, or no alert with the focus", code)
	}
	wantUnchanged(t, st)
}

func TestRefusedServerRepeatsNoSecret(t *testing.T) {
	const plain, theURL = "https://mcp.example/mcp", "the URL"
	st, ts, cookie := refusedForms(t)
	for name, tc := range map[string]struct {
		field, value, omitted string
	}{
		"user in the URL":         {urlField, "https://SENTINEL@mcp.example/mcp", theURL},
		"password in the URL":     {urlField, "https://u:SENTINEL@mcp.example/mcp", theURL},
		"query":                   {urlField, plain + "?token=SENTINEL", theURL},
		"fragment":                {urlField, plain + "#SENTINEL", theURL},
		"token in the path":       {urlField, "https://mcp.example/mcp/SENTINEL0123456789abcdef0123", theURL},
		"short token in the path": {urlField, "https://mcp.example/token/SENTINEL", theURL},
		"token as the path":       {urlField, "https://mcp.example/SENTINEL", theURL},
		"not a URL":               {urlField, "SENTINEL", theURL},
		"command argument":        {commandField, "server --token SENTINEL", "the command"},
		"bearer token":            {bearerField, "SENTINEL", "the bearer token"},
	} {
		form := url.Values{nameField: {takenName}, tc.field: {tc.value}}
		if tc.field == bearerField {
			form.Set(urlField, plain)
		}
		code, body := postForm(t, ts, cookie, "/portal/upstream", form)
		if code != http.StatusBadRequest || strings.Contains(body, "SENTINEL") {
			t.Errorf("%s: status %d, or the page repeats the secret", name, code)
		}
		controls := invalidControls(body)
		if len(controls) != 1 || !strings.Contains(controls[0], `name="name" value="taken"`) {
			t.Errorf("%s: the name is not kept with the focus", name)
		}
		if !strings.Contains(body, "Enter again what can have a secret: "+tc.omitted+".") {
			t.Errorf("%s: the page does not ask for %s", name, tc.omitted)
		}
		if tc.field == bearerField && !strings.Contains(body, `value="`+plain+`"`) {
			t.Errorf("%s: the page lost a plain URL", name)
		}
	}
	wantUnchanged(t, st)
}
