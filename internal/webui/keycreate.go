package webui

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/identity"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

const (
	// createdParam names the key whose token the portal shows once.
	createdParam    = "created"
	submissionField = "submission"
	newTokenTTL     = 2 * time.Minute
)

type newToken struct{ token, userID string }

// newTokens hands a fresh key's token from the create POST to the page it
// redirects to. A token is read once, dropped after newTokenTTL, and never
// written to disk.
type newTokens struct {
	mu sync.Mutex
	m  map[string]newToken
}

func (n *newTokens) put(keyID string, t newToken) {
	n.mu.Lock()
	n.m[keyID] = t
	n.mu.Unlock()
	time.AfterFunc(newTokenTTL, func() { n.take(keyID, t.userID) })
}

// take removes and returns the token of the user's new key; "" if it was
// already shown or is too old. Another user's attempt leaves it in place.
func (n *newTokens) take(keyID, userID string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	t := n.m[keyID]
	if t.userID != userID {
		return ""
	}
	delete(n.m, keyID)
	return t.token
}

// newSubmission is the single-use ID that a rendered create form carries.
func newSubmission() string { return rand.Text() }

// submissionOf returns the ID of the posted form, or a new one for a script.
func submissionOf(r *http.Request) string {
	return cmp.Or(r.PostForm.Get(submissionField), newSubmission())
}

// submissionKeyID derives the key ID from the form's submission ID, so the
// store recognizes a repeated submission by the ID.
func submissionKeyID(userID, submission string) string {
	return "k_" + submissionHash("key-submission", userID, submission)
}

func submissionHash(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:8])
}

func (ui *WebUI) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "unreadable form", http.StatusBadRequest)
		return
	}
	label := strings.TrimSpace(r.PostForm.Get(labelField))
	if label == "" {
		label = user.Username + " client"
	}
	names, err := ui.validateChosenUpstreams(r.Context(), user, r.PostForm[upstreamField])
	if err != nil {
		ui.refuseForm(w, r, user, "create", "", fieldError{upstreamField, err.Error()}, r.PostForm)
		return
	}
	ttl, err := parseKeyTTL(r.PostForm.Get(ttlField))
	if err != nil {
		ui.refuseForm(w, r, user, "create", "", fieldError{ttlField, err.Error()}, r.PostForm)
		return
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		http.Error(w, "rng failure", http.StatusInternalServerError)
		return
	}
	token := identity.StaticPrefix + hex.EncodeToString(raw)
	key := &store.Key{
		ID:         submissionKeyID(user.ID, submissionOf(r)),
		Kind:       store.KeyKindStatic,
		Label:      label,
		SecretHash: store.HashSecret(token),
		Upstreams:  names,
		TTLSeconds: ttl,
		CreatedAt:  time.Now().UTC(),
		UserID:     &user.ID,
	}
	isNew, err := ui.store.CreateKeyOnce(r.Context(), key)
	if err != nil {
		ui.logger.Error("create key", "error", err)
		http.Error(w, "could not create key", http.StatusInternalServerError)
		return
	}
	if isNew {
		ui.newTokens.put(key.ID, newToken{token: token, userID: user.ID})
	}
	http.Redirect(w, r, "/?"+url.Values{createdParam: {key.ID}}.Encode(), http.StatusSeeOther)
}

// spentForm explains a create result without a token: it was already shown, or
// the form was sent again after its key was revoked or removed.
func spentForm(keys []view.Key, id string) string {
	for _, k := range keys {
		if k.ID == id && !k.Revoked {
			return "Key " + k.Label + " exists. Its token was shown once and cannot be shown again. " +
				"If you did not copy it, revoke the key and create a new one."
		}
	}
	return "This form was already used, and its key was revoked or removed. Use the form below to create a new key."
}
