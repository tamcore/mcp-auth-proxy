package webui

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const manageOpen = `data-testid="manage" open`

func sendKeyForm(t *testing.T, address string, cookie *http.Cookie, input string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, address,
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
		networksForm:  {"trusted=laptop", "trusted=192.0.2.1&networks_rev=" + networksRev(nil, nil)},
		"upstreams":   {"upstream=gone", "upstream=" + testEcho},
		"authorize":   {"session=all&one_off=1&for=20s", "session=all"},
		"end-session": {"", ""},
	} {
		send := func(input string) *http.Response {
			t.Helper()
			return sendKeyForm(t, ts.URL+"/portal/key/"+action, cookie, input)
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

func TestRevokedKeyKeepsItsTimes(t *testing.T) {
	st, ts, cookie := refusedForms(t)
	used, success := time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC), time.Date(2026, 2, 3, 4, 5, 0, 0, time.UTC)
	if err := errors.Join(st.MarkKeyUsed(t.Context(), formKey, used), st.MarkKeySuccess(t.Context(), formKey, success),
		st.RevokeKey(t.Context(), formKey, time.Now())); err != nil {
		t.Fatal(err)
	}
	_, row, _ := strings.Cut(getBody(t, ts, cookie, "/"), `id="key-`+formKey+`"`)
	row, _, _ = strings.Cut(row, "</li>")
	for _, want := range []string{"2026-03-04T05:06", "2026-02-03T04:05", "/portal/key/delete"} {
		if !strings.Contains(row, want) {
			t.Errorf("the row of a revoked key has no %s", want)
		}
	}
	if strings.Contains(row, `data-testid="manage"`) || strings.Count(row, "<form") != 1 {
		t.Error("a revoked key can still be managed")
	}
}
