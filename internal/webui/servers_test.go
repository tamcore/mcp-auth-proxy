package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

func TestEffectiveServersListEachNameOnce(t *testing.T) {
	configured := []config.UpstreamConfig{
		{Name: "a", URL: "https://a"}, {Name: "b", URL: "https://b", Users: []string{testBob}}, {Name: "c", URL: "https://c"}}
	own := []*store.UserUpstream{
		{ID: "us_z", Name: "z", URL: "https://z"}, {ID: "us_b", Name: "b", URL: "https://own-b"},
		{ID: "us_c", Name: "c", Command: []string{"run"}}}
	describe := func(admin bool) []string {
		servers := effectiveServers(configured, own, admin, nil)
		out := make([]string, 0, len(servers))
		for _, s := range servers {
			d := s.Name + ":" + s.Kind + ":" + s.Replaces
			if s.Unusable {
				d += ":unusable"
			}
			out = append(out, d)
		}
		return out
	}
	want := []string{"a:global:", "b:own:shared", "c:global:", "z:own:", "c:own::unusable"}
	if got := describe(false); !slices.Equal(got, want) {
		t.Errorf("user: %q, want %q", got, want)
	}
	want = []string{"a:global:", "b:own:shared", "c:own:global", "z:own:"}
	if got := describe(true); !slices.Equal(got, want) {
		t.Errorf("admin: %q, want %q", got, want)
	}
}

func TestKeyServersMarkMissingOnesAndDropRepeats(t *testing.T) {
	const off, gone = "off", "gone"
	servers := []view.Server{{Name: "a"}, {Name: off, Unusable: true}}
	got := keyServers([]string{"a", gone, "a", off, gone}, servers)
	want := []view.KeyServer{{Name: "a"}, {Name: gone, Missing: true}, {Name: off, Missing: true}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

const mineServer = "mine"

// ownServer stores an own server of bob and returns its ID.
func ownServer(t *testing.T, st *store.Store, name string) string {
	t.Helper()
	u := &store.UserUpstream{ID: "us_" + name, UserID: linkUserID, Name: name, URL: "https://own.example/" + name,
		CreatedAt: time.Now().UTC()}
	if err := st.CreateUserUpstream(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// bobsKey stores a key of bob with exactly these servers.
func bobsKey(t *testing.T, st *store.Store, upstreams ...string) *store.Key {
	t.Helper()
	uid := linkUserID
	k := &store.Key{ID: "k_servers", Kind: store.KeyKindStatic, Label: "k", SecretHash: "h_servers",
		Upstreams: upstreams, CreatedAt: time.Now().UTC(), UserID: &uid}
	if err := st.CreateKey(t.Context(), k); err != nil {
		t.Fatal(err)
	}
	return k
}

func savedServers(t *testing.T, st *store.Store, id string) []string {
	t.Helper()
	k, err := st.KeyByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return k.Upstreams
}

func TestRepeatedServerNamesAreSavedOnceInListOrder(t *testing.T) {
	st, ts := newLinkUI(t, "https://idp/token")
	ownServer(t, st, testEcho)
	ownServer(t, st, mineServer)
	key := bobsKey(t, st, testEcho)
	bob := login(t, ts, testBob, linkPw)
	want := []string{testEcho, garmin, mineServer}
	submitted := []string{mineServer, testEcho, garmin, testEcho, mineServer}
	if code := postKeyUpstreams(t, ts, bob, key.ID, submitted...); code != http.StatusSeeOther {
		t.Fatalf("status %d", code)
	}
	if got := savedServers(t, st, key.ID); !slices.Equal(got, want) {
		t.Errorf("edited key: %q, want %q", got, want)
	}
	createKey(t, ts, bob, url.Values{labelField: {"new"}, upstreamField: {testEcho, mineServer, testEcho}})
	keys, err := st.ListKeys(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if k.Label == "new" && !slices.Equal(k.Upstreams, []string{testEcho, mineServer}) {
			t.Errorf("new key: %q", k.Upstreams)
		}
	}
}

func deleteOwnServer(t *testing.T, ts *httptest.Server, cookie *http.Cookie, id string) {
	t.Helper()
	if code, _ := postForm(t, ts, cookie, "/portal/upstream/delete", url.Values{"id": {id}}); code != http.StatusSeeOther {
		t.Fatalf("delete server: status %d", code)
	}
}

func TestPortalExplainsOverridesAndMissingServers(t *testing.T) {
	st, ts := newLinkUI(t, "https://idp/token")
	override, mine := ownServer(t, st, testEcho), ownServer(t, st, mineServer)
	key := bobsKey(t, st, testEcho, mineServer, testEcho) // a repeated name, as earlier versions saved it
	bob := login(t, ts, testBob, linkPw)
	body := portalBody(t, ts, bob)
	if n := strings.Count(body, `data-tools="`+testEcho+`"`); n != 1 {
		t.Errorf("%d Tools buttons for one name, want 1", n)
	}
	for _, want := range []string{"Takes precedence over the global server of the same name. If you delete yours, " +
		"your keys use the global one.", "it becomes unavailable for the keys that have it"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not say %q", want)
		}
	}

	deleteOwnServer(t, ts, bob, override)
	deleteOwnServer(t, ts, bob, mine)
	body = portalBody(t, ts, bob)
	if !strings.Contains(body, "mine (unavailable)") || strings.Contains(body, testEcho+" (unavailable)") {
		t.Error("only the server without a replacement must be unavailable")
	}
	if got := savedServers(t, st, key.ID); !slices.Equal(got, []string{testEcho, mineServer, testEcho}) {
		t.Errorf("a server deletion changed the key: %q", got)
	}
	if code := postKeyUpstreams(t, ts, bob, key.ID, testEcho); code != http.StatusSeeOther {
		t.Fatalf("status %d", code)
	}
	if got := savedServers(t, st, key.ID); !slices.Equal(got, []string{testEcho}) {
		t.Errorf("after saving: %q", got)
	}
}
