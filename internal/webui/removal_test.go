package webui

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const deleteKeyPath, deleteServerPath = "/portal/key/delete", "/portal/upstream/delete"

// seedRemovable gives alice one of each thing that the portal can remove, and
// returns the form IDs by path.
func seedRemovable(t *testing.T, st *store.Store) map[string]string {
	t.Helper()
	alice, now := seedUser(t, st, testAlice, linkPw), time.Now().UTC()
	key := &store.Key{ID: "k_gone", Kind: store.KeyKindStatic, Label: "l", SecretHash: "h", CreatedAt: now,
		UserID: &alice.ID}
	server := &store.UserUpstream{ID: "us_gone", UserID: alice.ID, Name: "mine", URL: "https://mcp.example/1"}
	device := &store.PushSubscription{ID: "ps_gone", UserID: alice.ID, Endpoint: "https://push.example/a", CreatedAt: now}
	passkey := &store.Passkey{ID: []byte("pk_gone"), UserID: alice.ID, Name: "n", Credential: "{}", CreatedAt: now}
	for _, err := range []error{
		st.CreateKey(t.Context(), key), st.RevokeKey(t.Context(), key.ID, now),
		st.CreateUserUpstream(t.Context(), server), st.SavePushSubscription(t.Context(), device),
		st.AddPasskey(t.Context(), passkey),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return map[string]string{
		deleteKeyPath: key.ID, deleteServerPath: server.ID, "/portal/push/delete": device.ID,
		"/settings/passkeys/delete": base64.RawURLEncoding.EncodeToString(passkey.ID),
	}
}

func TestSecondRemovalReturnsToTheList(t *testing.T) {
	st, ts := newTestUI(t)
	forms := seedRemovable(t, st)
	cookie := login(t, ts, testAlice, linkPw)
	lists := map[string]string{deleteKeyPath: "/", deleteServerPath: "/",
		"/portal/push/delete": settingsPath, "/settings/passkeys/delete": "/settings?done=passkey-delete"}
	for path, id := range forms {
		for range 2 {
			resp := request(t, ts, cookie, http.MethodPost, path, url.Values{"id": {id}})
			if to := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || to != lists[path] {
				t.Errorf("%s: status %d to %q, want 303 to %q", path, resp.StatusCode, to, lists[path])
			}
		}
	}
	resp := request(t, ts, cookie, http.MethodPost, "/portal/key/revoke", url.Values{"id": {"k_gone"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("revoke of a removed key: status %d, want 303", resp.StatusCode)
	}
}

func TestFailedRemovalIsNotShownAsDone(t *testing.T) {
	st, ts := newTestUI(t)
	forms := seedRemovable(t, st)
	cookie := login(t, ts, testAlice, linkPw)
	for _, table := range []string{"keys", "user_upstreams", "push_subscriptions", "passkeys"} {
		if _, err := st.DB().ExecContext(t.Context(), "ALTER TABLE "+table+" RENAME TO broken_"+table); err != nil {
			t.Fatal(err)
		}
	}
	for path, id := range forms {
		resp := request(t, ts, cookie, http.MethodPost, path, url.Values{"id": {id}})
		if resp.StatusCode != http.StatusInternalServerError {
			t.Errorf("%s: status %d, want 500", path, resp.StatusCode)
		}
	}
}
