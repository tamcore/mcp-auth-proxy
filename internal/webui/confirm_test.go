package webui

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	formType     = "application/x-www-form-urlencoded"
	jsonType     = "application/json"
	beginAdd     = "/settings/passkeys/begin"
	beginConfirm = "/settings/passkeys/confirm"
	finishAdd    = "/settings/passkeys/finish?name=new"
	oldPw        = "old-password"
)

// browser is a signed-in client that keeps the cookies of a ceremony.
type browser struct {
	t       *testing.T
	ts      *httptest.Server
	cookies map[string]*http.Cookie
}

func newBrowser(t *testing.T, ts *httptest.Server, session *http.Cookie) *browser {
	t.Helper()
	return &browser{t: t, ts: ts, cookies: map[string]*http.Cookie{session.Name: session}}
}

// post returns the status and the challenge in the answer, if any.
func (b *browser) post(path, contentType, body string) (int, string) {
	b.t.Helper()
	req, err := http.NewRequest(http.MethodPost, b.ts.URL+path, strings.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	for _, c := range resp.Cookies() {
		b.cookies[c.Name] = c
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	_ = json.Unmarshal(raw, &opts)
	return resp.StatusCode, opts.PublicKey.Challenge
}

func (b *browser) beginWithPassword(pw string) (int, string) {
	b.t.Helper()
	return b.post(beginAdd, formType, url.Values{currentField: {pw}}.Encode())
}

// attestation answers a registration challenge of the test UI.
func (a *authenticator) attestation(t *testing.T, challenge string) string {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	const attestedData = 0x40
	auth := append(a.authData("proxy.local", attestedData), make([]byte, 16)...) // AAGUID
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(a.id)))
	auth = append(append(auth, a.id...), a.coseKey(t)...)
	object := append([]byte("\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58"), byte(len(auth)))
	raw, err := json.Marshal(map[string]any{"id": b64(a.id), "rawId": b64(a.id), typeField: "public-key",
		"response": map[string]string{"attestationObject": b64(append(object, auth...)),
			"clientDataJSON": b64(clientData(t, "webauthn.create", challenge, "http://proxy.local"))}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestPasskeyIsAddedAfterAConfirmation(t *testing.T) {
	st, ts := newTestUI(t)
	alice := seedUser(t, st, testAlice, oldPw)
	b := newBrowser(t, ts, login(t, ts, testAlice, oldPw))

	first := newAuthenticator(t, alice.ID, "pk_first")
	code, challenge := b.beginWithPassword(oldPw)
	if code != http.StatusOK {
		t.Fatalf("begin with the password: %d", code)
	}
	if code, _ := b.post(finishAdd, jsonType, first.attestation(t, challenge)); code != http.StatusOK {
		t.Fatalf("finish: %d", code)
	}
	const next = "/portal/audit?q=1"
	if code, opened, _ := first.login(t, ts, next); code != http.StatusOK || opened != next {
		t.Fatalf("login with the new passkey: %d, opens %q", code, opened)
	}

	second := newAuthenticator(t, alice.ID, "pk_second")
	code, challenge = b.post(beginConfirm, jsonType, "")
	if code != http.StatusOK {
		t.Fatalf("begin a confirmation: %d", code)
	}
	code, challenge = b.post(beginAdd, jsonType, first.assertion(t, challenge))
	if code != http.StatusOK {
		t.Fatalf("begin with a passkey: %d", code)
	}
	if code, _ := b.post(finishAdd, jsonType, second.attestation(t, challenge)); code != http.StatusOK {
		t.Fatalf("finish after a passkey: %d", code)
	}
	if code, _, _ := second.login(t, ts, "/"); code != http.StatusOK {
		t.Fatalf("login with the second passkey: %d", code)
	}
}

// refusedProof is a way to add a passkey that must fail with this status.
type refusedProof struct {
	try  func(*browser) int
	want int
}

func refusedProofs(t *testing.T, own, foreign, added *authenticator) map[string]refusedProof {
	return map[string]refusedProof{
		"no proof": {func(b *browser) int {
			code, _ := b.post(beginAdd, jsonType, "")
			return code
		}, http.StatusForbidden},
		"wrong password": {func(b *browser) int {
			code, _ := b.beginWithPassword("wrong")
			return code
		}, http.StatusBadRequest},
		"password in the address": {func(b *browser) int {
			code, _ := b.post(beginAdd+"?current="+oldPw, formType, "")
			return code
		}, http.StatusForbidden},
		"passkey of another user": {func(b *browser) int {
			_, challenge := b.post(beginConfirm, jsonType, "")
			code, _ := b.post(beginAdd, jsonType, foreign.assertion(t, challenge))
			return code
		}, http.StatusForbidden},
		"answer to another challenge": {func(b *browser) int {
			b.post(beginConfirm, jsonType, "")
			code, _ := b.post(beginAdd, jsonType, own.assertion(t, "AAAA"))
			return code
		}, http.StatusForbidden},
		"answer to a login challenge": {func(b *browser) int {
			_, challenge := b.post("/login/passkey/begin", jsonType, "")
			code, _ := b.post(beginAdd, jsonType, own.assertion(t, challenge))
			return code
		}, http.StatusForbidden},
		"used answer": {func(b *browser) int {
			_, challenge := b.post(beginConfirm, jsonType, "")
			confirmation, answer := b.cookies[ceremonyCookie], own.assertion(t, challenge)
			if code, _ := b.post(beginAdd, jsonType, answer); code != http.StatusOK {
				t.Fatalf("first use: %d", code)
			}
			b.cookies[ceremonyCookie] = confirmation
			code, _ := b.post(beginAdd, jsonType, answer)
			return code
		}, http.StatusForbidden},
		"registration with a confirmation challenge": {func(b *browser) int {
			_, challenge := b.post(beginConfirm, jsonType, "")
			code, _ := b.post(finishAdd, jsonType, added.attestation(t, challenge))
			return code
		}, http.StatusBadRequest},
	}
}

func TestPasskeyIsNotAddedWithoutAConfirmation(t *testing.T) {
	st, ts := newTestUI(t)
	alice := seedUser(t, st, testAlice, oldPw)
	bob := seedUser(t, st, testBob, oldPw)
	own := newAuthenticator(t, alice.ID, "pk_own")
	own.store(t, st)
	foreign := newAuthenticator(t, bob.ID, "pk_foreign")
	foreign.store(t, st)
	added := newAuthenticator(t, alice.ID, "pk_added")
	for name, tc := range refusedProofs(t, own, foreign, added) {
		if code := tc.try(newBrowser(t, ts, login(t, ts, testAlice, oldPw))); code != tc.want {
			t.Errorf("%s: %d, want %d", name, code, tc.want)
		}
	}
	if list, err := st.ListPasskeys(t.Context(), alice.ID); err != nil || len(list) != 1 {
		t.Errorf("%d passkeys, %v; want only the first one", len(list), err)
	}
	b := newBrowser(t, ts, login(t, ts, testBob, oldPw))
	if err := st.DeletePasskey(t.Context(), bob.ID, foreign.id); err != nil {
		t.Fatal(err)
	}
	if code, _ := b.post(beginConfirm, jsonType, ""); code != http.StatusBadRequest {
		t.Errorf("confirmation without a passkey: %d, want 400", code)
	}
}

// TestResetEndsAnOpenRegistration resets the password between the two steps of a
// registration. The same browser then logs in as the same user again.
func TestResetEndsAnOpenRegistration(t *testing.T) {
	st, ts := newTestUI(t)
	alice, bob := seedUser(t, st, testAlice, oldPw), seedUser(t, st, testBob, oldPw)
	begin := func(b *browser, pw string) string {
		t.Helper()
		code, challenge := b.beginWithPassword(pw)
		if code != http.StatusOK {
			t.Fatalf("begin: %d", code)
		}
		return challenge
	}
	a, other := newBrowser(t, ts, login(t, ts, testAlice, oldPw)), newBrowser(t, ts, login(t, ts, testBob, oldPw))
	stale, unaffected := begin(a, oldPw), begin(other, oldPw)

	now := time.Now().UTC()
	token, err := st.CreateInvite(t.Context(), alice.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := store.HashPassword(newPw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsumeInvite(t.Context(), token, hash, now, now); err != nil {
		t.Fatal(err)
	}
	a.cookies[SessionCookie] = login(t, ts, testAlice, newPw)
	added := newAuthenticator(t, alice.ID, "pk_after_reset")
	open := a.cookies[ceremonyCookie]
	for range 2 { // the first try uses the registration up
		a.cookies[ceremonyCookie] = open
		if code, _ := a.post(finishAdd, jsonType, added.attestation(t, stale)); code != http.StatusBadRequest {
			t.Errorf("finish of a registration from before the reset: %d, want 400", code)
		}
	}
	if list, err := st.ListPasskeys(t.Context(), alice.ID); err != nil || len(list) != 0 {
		t.Errorf("%d passkeys after the reset, %v", len(list), err)
	}
	if code, _ := a.beginWithPassword(oldPw); code != http.StatusBadRequest {
		t.Errorf("confirmation with the old password: %d, want 400", code)
	}
	if code, _ := a.post(finishAdd, jsonType, added.attestation(t, begin(a, newPw))); code != http.StatusOK {
		t.Errorf("a new registration after a new confirmation: %d", code)
	}
	foreign := newAuthenticator(t, bob.ID, "pk_bob")
	if code, _ := other.post(finishAdd, jsonType, foreign.attestation(t, unaffected)); code != http.StatusOK {
		t.Errorf("the registration of another user: %d", code)
	}
}

func TestConfirmationsHaveTheirOwnLimit(t *testing.T) {
	st, ts := newTestUI(t)
	seedUser(t, st, testAlice, oldPw)
	b := newBrowser(t, ts, login(t, ts, testAlice, oldPw))
	for range maxFailedLogins {
		if code, _ := b.beginWithPassword("wrong"); code != http.StatusBadRequest {
			t.Fatalf("wrong password: %d, want 400", code)
		}
	}
	if code, _ := b.beginWithPassword(oldPw); code != http.StatusTooManyRequests {
		t.Errorf("passkey: %d, want 429", code)
	}
	form := url.Values{currentField: {oldPw}, pwField: {newPw}, pw2Field: {newPw}}
	if code, _ := b.post("/settings/password", formType, form.Encode()); code != http.StatusTooManyRequests {
		t.Errorf("password change: %d, want 429", code)
	}
	login(t, ts, testAlice, oldPw) // the owner can still log in
}

func TestResetByAnAdminRemovesPasskeys(t *testing.T) {
	st, ts := newTestUI(t)
	alice := seedUser(t, st, testAlice, oldPw)
	old := newAuthenticator(t, alice.ID, "pk_old")
	old.store(t, st)
	token, err := st.CreateInvite(t.Context(), alice.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _ := old.login(t, ts, "/"); code != http.StatusOK {
		t.Fatalf("passkey before the link is used: %d", code)
	}
	form := url.Values{pwField: {newPw}, pw2Field: {newPw}}
	if code, body := postForm(t, ts, nil, "/invite/"+token, form); code != http.StatusFound {
		t.Fatalf("reset: %d %s", code, body)
	}
	if code, _, session := old.login(t, ts, "/"); code != http.StatusUnauthorized || session != nil {
		t.Fatalf("the old passkey after the reset: %d, session %v", code, session != nil)
	}
	login(t, ts, testAlice, newPw)
}

func TestPasswordChangeShowsTheRemainingPasskeys(t *testing.T) {
	st, ts := newTestUI(t)
	alice := seedUser(t, st, testAlice, oldPw)
	cookie := login(t, ts, testAlice, oldPw)
	const note, flash = "These passkeys still log in after the change", "Your passkeys still log in"
	page := func() string {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/settings?done=password", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(cookie)
		resp, err := noRedirectClient().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("settings: %d %v", resp.StatusCode, err)
		}
		return string(body)
	}
	if body := page(); strings.Contains(body, note) ||
		strings.Contains(body, flash) {
		t.Error("passkeys are named although there are none")
	}
	newAuthenticator(t, alice.ID, "pk_laptop").store(t, st)
	body := page()
	for _, want := range []string{note, flash, ">pk_laptop</strong>", `action="/settings/passkeys/delete"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not contain %q", want)
		}
	}
}
