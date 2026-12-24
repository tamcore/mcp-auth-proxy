package webui

import (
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

type newToken struct {
	token    string
	userID   string
	deadline time.Time
}

// newTokens hands a fresh key's token from the create POST to the page it
// redirects to. A token is read once and never written to disk.
type newTokens struct {
	mu sync.Mutex
	m  map[string]newToken
}

func (n *newTokens) put(keyID string, t newToken, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, v := range n.m {
		if !now.Before(v.deadline) {
			delete(n.m, k)
		}
	}
	n.m[keyID] = t
}

// take removes and returns the token of the user's new key; "" if it was
// already shown or is too old. Another user's attempt leaves it in place.
func (n *newTokens) take(keyID, userID string, now time.Time) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	t, ok := n.m[keyID]
	if !ok || t.userID != userID {
		return ""
	}
	delete(n.m, keyID)
	if !now.Before(t.deadline) {
		return ""
	}
	return t.token
}

// newSubmission is the single-use ID that a rendered create form carries.
func newSubmission() string { return rand.Text() }

// submissionKeyID derives the key ID from the form's submission ID, so the
// primary key lets one rendered form create one key, also after a restart.
func submissionKeyID(userID, submission string) string {
	sum := sha256.Sum256([]byte("key-submission\x00" + userID + "\x00" + submission))
	return "k_" + hex.EncodeToString(sum[:8])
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
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ttl, err := parseKeyTTL(r.PostForm.Get("ttl"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	submission := r.PostForm.Get(submissionField)
	if submission == "" {
		submission = newSubmission() // a script, not the portal form
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		http.Error(w, "rng failure", http.StatusInternalServerError)
		return
	}
	token, now := identity.StaticPrefix+hex.EncodeToString(raw), time.Now().UTC()
	key := &store.Key{
		ID:         submissionKeyID(user.ID, submission),
		Kind:       store.KeyKindStatic,
		Label:      label,
		SecretHash: store.HashSecret(token),
		Upstreams:  names,
		TTLSeconds: ttl,
		CreatedAt:  now,
		UserID:     &user.ID,
	}
	if err := ui.store.CreateKey(r.Context(), key); err == nil {
		ui.newTokens.put(key.ID, newToken{token: token, userID: user.ID, deadline: now.Add(newTokenTTL)}, now)
	} else if _, lookup := ui.store.KeyByID(r.Context(), key.ID); lookup != nil {
		ui.logger.Error("create key", "error", err)
		http.Error(w, "could not create key", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/?"+url.Values{createdParam: {key.ID}}.Encode(), http.StatusSeeOther)
}

// createdLabel returns the label of the key id in keys, "" if it is not there.
func createdLabel(keys []view.Key, id string) string {
	for _, k := range keys {
		if k.ID == id && !k.Revoked {
			return k.Label
		}
	}
	return ""
}
