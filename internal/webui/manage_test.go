package webui

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const manageOpen = `data-testid="manage" open`

// TestKeyFormsComeBackToTheirKey checks that a refused form opens the controls
// of its key only, and that an accepted one leads to the row of the key.
func TestKeyFormsComeBackToTheirKey(t *testing.T) {
	st, ts, cookie := refusedForms(t)
	first, err := st.KeyByID(t.Context(), formKey)
	if err != nil {
		t.Fatal(err)
	}
	other := &store.Key{ID: "k_other", Kind: store.KeyKindStatic, Label: "second", SecretHash: "h2",
		Upstreams: []string{testEcho}, UserID: first.UserID}
	if err := st.CreateKey(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(getBody(t, ts, cookie, "/"), manageOpen) {
		t.Error("the controls of a key are open without a reason")
	}
	for action, form := range map[string]struct{ refused, accepted string }{
		ttlField:      {"ttl=20s", "ttl=2h"},
		networksForm:  {"trusted=laptop", "trusted=192.0.2.1"},
		"upstreams":   {"upstream=gone", "upstream=" + testEcho},
		"authorize":   {"for=20s", ""},
		"end-session": {"", ""},
	} {
		send := func(input string) *http.Response {
			t.Helper()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/portal/key/"+action,
				strings.NewReader("id="+formKey+"&"+input))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(cookie)
			resp, err := noRedirectClient().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = resp.Body.Close() })
			return resp
		}
		if form.refused != "" {
			page, err := io.ReadAll(send(form.refused).Body)
			if err != nil {
				t.Fatal(err)
			}
			_, row, _ := strings.Cut(string(page), `id="key-`+formKey+`"`)
			row, _, _ = strings.Cut(row, "</li>")
			if strings.Count(string(page), manageOpen) != 1 || !strings.Contains(row, manageOpen) {
				t.Errorf("%s: a refused form does not open the controls of its key, or opens others", action)
			}
		}
		resp := send(form.accepted)
		if to := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || to != "/#key-"+formKey {
			t.Errorf("%s: status %d to %q", action, resp.StatusCode, to)
		}
	}
}
