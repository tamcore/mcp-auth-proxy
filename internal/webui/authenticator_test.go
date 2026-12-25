package webui

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const typeField = "type"

// authenticator is a software passkey for the relying party of the test UI.
type authenticator struct {
	key   *ecdsa.PrivateKey
	id    []byte
	user  string
	count uint32
}

func newAuthenticator(t *testing.T, userID, credentialID string) *authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &authenticator{key: key, id: []byte(credentialID), user: userID}
}

// coseKey is the public key as a COSE ES256 key.
func (a *authenticator) coseKey(t *testing.T) []byte {
	t.Helper()
	point, err := a.key.PublicKey.Bytes() // 0x04, x, y
	if err != nil {
		t.Fatal(err)
	}
	out := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 32}
	out = append(out, point[1:33]...)
	return append(append(out, 0x22, 0x58, 32), point[33:]...)
}

// store saves the passkey as if its user had added it.
func (a *authenticator) store(t *testing.T, st *store.Store) {
	t.Helper()
	raw, err := json.Marshal(webauthn.Credential{ID: a.id, PublicKey: a.coseKey(t),
		Flags: webauthn.CredentialFlags{UserPresent: true, UserVerified: true}})
	if err != nil {
		t.Fatal(err)
	}
	user, err := st.UserByID(context.Background(), a.user)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddPasskey(context.Background(), user, &store.Passkey{ID: a.id, Name: string(a.id),
		Credential: string(raw), CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
}

// authData is the authenticator data: user present and verified.
func (a *authenticator) authData(host string, extraFlags byte) []byte {
	a.count++
	rp := sha256.Sum256([]byte(host))
	return binary.BigEndian.AppendUint32(append(rp[:], 0x05|extraFlags), a.count)
}

func clientData(t *testing.T, ceremony, challenge, origin string) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]string{typeField: ceremony, "challenge": challenge, "origin": origin})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// assertion answers a challenge of the test UI at http://proxy.local.
func (a *authenticator) assertion(t *testing.T, challenge string) string {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	client := clientData(t, "webauthn.get", challenge, "http://proxy.local")
	auth := a.authData("proxy.local", 0)
	hash := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, auth...), hash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"id": b64(a.id), "rawId": b64(a.id), typeField: "public-key",
		"response": map[string]string{"authenticatorData": b64(auth), "clientDataJSON": b64(client),
			"signature": b64(sig), "userHandle": b64([]byte(a.user))}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// beginCeremony starts a WebAuthn ceremony and returns its challenge and cookie.
func beginCeremony(t *testing.T, ts *httptest.Server, path string) (string, *http.Cookie) {
	t.Helper()
	resp, err := noRedirectClient().Post(ts.URL+path, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var opts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&opts); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d %v", path, resp.StatusCode, err)
	}
	for _, c := range resp.Cookies() {
		if c.Name == ceremonyCookie {
			return opts.PublicKey.Challenge, c
		}
	}
	t.Fatalf("%s set no ceremony cookie", path)
	return "", nil
}

// login signs in with the passkey and returns the status, the page to open
// next and the session cookie.
func (a *authenticator) login(t *testing.T, ts *httptest.Server, next string) (int, string, *http.Cookie) {
	t.Helper()
	challenge, cookie := beginCeremony(t, ts, "/login/passkey/begin")
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/login/passkey/finish?next="+url.QueryEscape(next),
		strings.NewReader(a.assertion(t, challenge)))
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(cookie)
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		Redirect string `json:"redirect"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body.Redirect, sessionCookie(resp)
}
