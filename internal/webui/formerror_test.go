package webui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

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

func TestRefusedFormsKeepTheirInputAndChangeNothing(t *testing.T) {
	st, ts, _, _ := newTestWebUI(t)
	user := seedUser(t, st, testAlice, linkPw)
	key := &store.Key{ID: "k_form", Kind: store.KeyKindStatic, Label: "l", SecretHash: "h",
		Upstreams: []string{testEcho}, UserID: &user.ID}
	if err := st.CreateKey(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUserUpstream(t.Context(), &store.UserUpstream{ID: "us_1", UserID: user.ID, Name: "taken",
		URL: "https://mcp.example/1"}); err != nil {
		t.Fatal(err)
	}
	cookie := login(t, ts, testAlice, linkPw)
	for path, tc := range map[string]struct {
		form url.Values
		want []string
	}{
		"/portal/key/ttl": {url.Values{ttlField: {"30s"}}, []string{`value="30s"`}},
		"/portal/key/networks": {url.Values{"allowed": {"10.0.0.0/8"}, "trusted": {"laptop"}},
			[]string{`value="10.0.0.0/8"`, `value="laptop"`}},
		"/portal/key/authorize": {url.Values{"one_off": {"1"}, fieldFor: {"30s"}}, []string{`value="30s"`}},
		"/portal/key/upstreams": {url.Values{upstreamField: {"gone"}}, []string{"is not available to you"}},
		"/portal/upstream": {url.Values{nameField: {"taken"}, urlField: {"https://mcp.example/2"},
			bearerField: {"synthetic"}},
			[]string{`value="taken"`, `value="https://mcp.example/2"`, "already have a server with this name"}},
	} {
		tc.form.Set("id", key.ID)
		code, body := postForm(t, ts, cookie, path, tc.form)
		if code != http.StatusBadRequest || strings.Contains(body, "synthetic") {
			t.Errorf("%s: status %d, or the page has the token", path, code)
		}
		for _, want := range append(tc.want, "autofocus") {
			if !strings.Contains(body, want) {
				t.Errorf("%s: no %s in the page", path, want)
			}
		}
	}
	got, err := st.KeyByID(t.Context(), key.ID)
	if err != nil || got.TTLSeconds != 0 || len(got.AllowedCIDRs) != 0 || len(got.Upstreams) != 1 {
		t.Errorf("a refused form changed the key: %+v, %v", got, err)
	}
}
