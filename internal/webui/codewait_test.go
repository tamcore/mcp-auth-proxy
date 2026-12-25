package webui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestPortalNamesTheWaitAfterWrongCodes(t *testing.T) {
	st, ts := newTestUI(t)
	user := seedUser(t, st, testAlice, linkPw)
	key := &store.Key{ID: "k_wait", Kind: store.KeyKindStatic, Label: "guesser", SecretHash: "hw",
		Upstreams: []string{}, UserID: &user.ID, CreatedAt: time.Now()}
	if err := st.CreateKey(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	cookie := login(t, ts, testAlice, linkPw)
	const notice = "Too many wrong one-time codes"
	setWait := func(end time.Time) {
		t.Helper()
		if _, err := st.DB().ExecContext(t.Context(), `UPDATE keys SET code_wait_until = ?`,
			store.FormatTime(end)); err != nil {
			t.Fatal(err)
		}
	}
	setWait(time.Now().Add(-time.Second))
	if strings.Contains(portalBody(t, ts, cookie), notice) {
		t.Error("the page names a wait that is over")
	}
	setWait(time.Now().Add(time.Hour))
	if !strings.Contains(portalBody(t, ts, cookie), notice) {
		t.Error("the page does not name the wait")
	}
	code, _ := postForm(t, ts, cookie, "/portal/key/authorize",
		url.Values{"id": {key.ID}, sessionField: {sessionAll}})
	if code >= http.StatusBadRequest {
		t.Fatalf("authorize during the wait: status %d", code)
	}
	if strings.Contains(portalBody(t, ts, cookie), notice) {
		t.Error("the wait stays after the owner authorized the key")
	}
}
