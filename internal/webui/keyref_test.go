package webui

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// TestEqualLabelsAreToldApartWithoutTheirIDs uses an older CLI key, whose ID
// repeats the first bytes of its token.
func TestEqualLabelsAreToldApartWithoutTheirIDs(t *testing.T) {
	st, ts, g := newTestUIGate(t)
	owner := seedUser(t, st, testAlice, linkPw)
	const legacyID, freshID = "k_00112233aabbccdd", "k_ffeeddccbbaa9988"
	now := time.Now().UTC()
	for i, id := range []string{legacyID, freshID} {
		k := &store.Key{ID: id, Kind: store.KeyKindStatic, Label: testClaude, SecretHash: id,
			Upstreams: []string{testEcho}, TTLSeconds: 90, CreatedAt: now.Add(time.Duration(i)), UserID: &owner.ID}
		if err := st.CreateKey(t.Context(), k); err != nil {
			t.Fatal(err)
		}
		if _, err := g.Block(t.Context(), k, "echo__echo"); err != nil {
			t.Fatal(err)
		}
	}
	body := portalBody(t, ts, login(t, ts, testAlice, linkPw))
	refs := func(testID string) map[string]bool {
		out := map[string]bool{}
		for _, m := range regexp.MustCompile(`data-testid="`+testID+`">(#[0-9a-f]{8})\b`).FindAllStringSubmatch(body, -1) {
			out[m[1]] = true
		}
		return out
	}
	cards, list := refs("pending-key-ref"), refs("key-ref")
	if len(cards) != 2 || len(list) != 2 {
		t.Fatalf("want two different references, cards %v, list %v", cards, list)
	}
	for ref := range cards {
		if !list[ref] {
			t.Errorf("card reference %s is not in the key list %v", ref, list)
		}
		if strings.Contains(legacyID+freshID, ref[1:]) {
			t.Errorf("reference %s repeats a key ID", ref)
		}
	}
	text := regexp.MustCompile(`<[^>]*>`).ReplaceAllString(body, "")
	if strings.Contains(text, legacyID) || strings.Contains(text, freshID) {
		t.Error("the page shows a key ID")
	}
	if got := strings.Count(body, "Approve for 1m30s"); got != 2 {
		t.Errorf("%d buttons name the 90 second session, want 2", got)
	}
}
