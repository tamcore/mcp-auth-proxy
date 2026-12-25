package webui

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestEditKeyNetworks(t *testing.T) {
	st, ts := newLinkUI(t, "https://idp/token")
	ctx := context.Background()
	uid := linkUserID
	key := &store.Key{ID: "k_nets", Kind: store.KeyKindStatic, Label: "claude-cli", SecretHash: "h_nets",
		Upstreams: []string{testEcho}, CreatedAt: time.Now().UTC(), UserID: &uid}
	if err := st.CreateKey(ctx, key); err != nil {
		t.Fatal(err)
	}
	bob := login(t, ts, testBob, linkPw)
	alice := login(t, ts, testAlice, linkPw)
	edit := func(c *http.Cookie, allowed, trusted string) int {
		k, err := st.KeyByID(ctx, key.ID)
		if err != nil {
			t.Fatal(err)
		}
		return postStatus(t, ts, c, "/portal/key/networks", url.Values{"id": {key.ID}, allowedField: {allowed},
			trustedField: {trusted}, networksRevField: {networksRev(k.AllowedCIDRs, k.TrustedCIDRs)}})
	}
	nets := func() string {
		k, err := st.KeyByID(ctx, key.ID)
		if err != nil {
			t.Fatal(err)
		}
		return formatNetworks(k.AllowedCIDRs) + " | " + formatNetworks(k.TrustedCIDRs)
	}

	if code := edit(alice, "", "192.168.69.211"); code != http.StatusNotFound {
		t.Fatalf("another user's key: want 404, got %d", code)
	}
	if code := edit(bob, "", "laptop"); code != http.StatusBadRequest {
		t.Fatalf("invalid network: want 400, got %d", code)
	}
	if code := edit(bob, "", strings.Repeat("10.0.0.1 ", maxKeyNetworks+1)); code != http.StatusBadRequest {
		t.Fatalf("too many networks: want 400, got %d", code)
	}
	if code := edit(bob, "192.168.69.0/24,\n10.1.0.0/16", "192.168.69.211"); code != http.StatusSeeOther ||
		nets() != "192.168.69.0/24, 10.1.0.0/16 | 192.168.69.211/32" {
		t.Fatalf("set: code %d, networks %q", code, nets())
	}
	if !strings.Contains(portalBody(t, ts, bob), "pre-authorized from 192.168.69.211/32") {
		t.Fatal("portal must show the pre-authorized networks")
	}
	if code := edit(bob, "", ""); code != http.StatusSeeOther || nets() != " | " {
		t.Fatalf("clear: code %d, networks %q", code, nets())
	}
	if err := st.RevokeKey(ctx, key.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if code := edit(bob, "", "192.168.69.211"); code != http.StatusNotFound {
		t.Fatalf("revoked key: want 404, got %d", code)
	}
}

// shownRev returns the networks revision that the form of the only key has.
func shownRev(t *testing.T, body string) string {
	t.Helper()
	found := regexp.MustCompile(`name="networks_rev" value="([0-9a-f]+)"`).FindAllStringSubmatch(body, -1)
	if len(found) != 1 {
		t.Fatalf("%d forms with a networks revision, want 1", len(found))
	}
	return found[0][1]
}

func TestOutdatedNetworksFormChangesNothing(t *testing.T) {
	const saved = "10.1.0.0/16 | "
	st, ts, cookie := refusedForms(t)
	save := func(rev, allowed, trusted string) (int, string) {
		return postForm(t, ts, cookie, "/portal/key/networks", url.Values{"id": {formKey},
			networksRevField: {rev}, allowedField: {allowed}, trustedField: {trusted}})
	}
	nets := func() string {
		k, err := st.KeyByID(t.Context(), formKey)
		if err != nil {
			t.Fatal(err)
		}
		return formatNetworks(k.AllowedCIDRs) + " | " + formatNetworks(k.TrustedCIDRs)
	}
	if code, _ := save(shownRev(t, portalBody(t, ts, cookie)), "", "192.168.69.211"); code != http.StatusSeeOther {
		t.Fatalf("first save: status %d", code)
	}
	old := shownRev(t, portalBody(t, ts, cookie))
	if code, _ := save(old, "10.1.0.0/16", ""); code != http.StatusSeeOther || nets() != saved {
		t.Fatalf("a current form: status %d, networks %q", code, nets())
	}
	if code, _ := save(old, "10.1.0.0/16", ""); code != http.StatusSeeOther || nets() != saved {
		t.Fatalf("the same form again: status %d, networks %q", code, nets())
	}

	const invalid = "laptop"
	_, body := save(old, invalid, "192.168.69.211")
	if shownRev(t, body) != old {
		t.Error("a field error made an outdated form current")
	}
	for name, rev := range map[string]string{"an old page": old, "a page without the revision": ""} {
		code, body := save(rev, "10.2.0.0/16", "192.168.69.211")
		if code != http.StatusBadRequest || nets() != saved {
			t.Errorf("%s: status %d, networks %q", name, code, nets())
		}
		for _, want := range []string{networksChanged, "only allow from 10.1.0.0/16; pre-authorized from no network",
			`name="allowed" value="10.2.0.0/16"`, `name="trusted" value="192.168.69.211"`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the page does not have %q", name, want)
			}
		}
		old = shownRev(t, body)
	}
	if code, _ := save(old, "10.2.0.0/16", "192.168.69.211"); code != http.StatusSeeOther ||
		nets() != "10.2.0.0/16 | 192.168.69.211/32" {
		t.Errorf("the second save after the refusal: status %d, networks %q", code, nets())
	}
}
