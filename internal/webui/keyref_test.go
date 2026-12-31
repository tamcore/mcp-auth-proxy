package webui

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const legacyID, freshID = "k_00112233aabbccdd", "k_ffeeddccbbaa9988"

// seedTwins gives alice two blocked keys with the same label and creation
// time. One is an older CLI key, whose ID repeats the first bytes of its token.
func seedTwins(t *testing.T, st *store.Store, g *gate.Gate, now time.Time) *store.User {
	t.Helper()
	owner := seedUser(t, st, testAlice, linkPw)
	for _, id := range []string{legacyID, freshID} {
		k := &store.Key{ID: id, Kind: store.KeyKindStatic, Label: testClaude, SecretHash: id,
			Upstreams: []string{testEcho}, TTLSeconds: 90, CreatedAt: now, UserID: &owner.ID}
		if err := st.CreateKey(t.Context(), k); err != nil {
			t.Fatal(err)
		}
		if _, err := g.Block(t.Context(), k, echoTool()); err != nil {
			t.Fatal(err)
		}
	}
	return owner
}

func TestEqualLabelsAreToldApart(t *testing.T) {
	st, ts, g := newTestUIGate(t)
	now := time.Now().UTC()
	owner := seedTwins(t, st, g, now)
	cookie := login(t, ts, testAlice, linkPw)
	body := portalBody(t, ts, cookie)
	want := map[string]string{} // reference by key ID, from the key list
	for id, chunk := range byKeyID(body) {
		want[id] = refRE.FindStringSubmatch(chunk)[1]
	}
	if len(want) != 2 || want[legacyID] == want[freshID] {
		t.Fatalf("want two different references, got %v", want)
	}
	pending, err := st.PendingChallengesForUser(t.Context(), owner.ID, now)
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending: %d, %v", len(pending), err)
	}
	for _, page := range []string{body, portalBody(t, ts, cookie)} { // stable after a reload
		for _, p := range pending {
			card := between(page, `data-pending-id="`+p.ID+`"`, "</li>")
			if m := refRE.FindStringSubmatch(card); m == nil || m[1] != want[p.KeyID] {
				t.Errorf("card of %s shows %v, its list entry %s", p.KeyID, m, want[p.KeyID])
			}
			for _, action := range []string{"/portal/pending/" + p.ID + "/approve", "/deny/" + p.ID} {
				if !strings.Contains(card, action) {
					t.Errorf("card of %s has no %s", p.KeyID, action)
				}
			}
		}
	}
}

func TestKeyReferencesShowNoKeyID(t *testing.T) {
	st, ts, g := newTestUIGate(t)
	seedTwins(t, st, g, time.Now().UTC())
	body := portalBody(t, ts, login(t, ts, testAlice, linkPw))
	for id, chunk := range byKeyID(body) {
		if ref := refRE.FindStringSubmatch(chunk)[1]; strings.Contains(legacyID+freshID, ref) {
			t.Errorf("reference %s of %s repeats a key ID", ref, id)
		}
	}
	text := regexp.MustCompile(`<[^>]*>`).ReplaceAllString(body, "")
	if strings.Contains(text, legacyID) || strings.Contains(text, freshID) {
		t.Error("the page shows a key ID")
	}
	if got := strings.Count(body, "Default (1m30s)"); got != 2 {
		t.Errorf("%d selectors name the 90 second session, want 2", got)
	}
}

var refRE = regexp.MustCompile(`-ref">#([0-9a-f]{8})\b`)

func between(s, from, to string) string {
	_, s, _ = strings.Cut(s, from)
	s, _, _ = strings.Cut(s, to)
	return s
}

// byKeyID maps each key in the list to its part of the page.
func byKeyID(body string) map[string]string {
	out := map[string]string{}
	for _, chunk := range strings.Split(body, `data-testid="key">`)[1:] {
		out[between(chunk, `name="id" value="`, `"`)] = chunk
	}
	return out
}
