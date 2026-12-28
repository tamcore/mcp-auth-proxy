package webui

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestAuditPagesAndLabels(t *testing.T) {
	st, ts := newTestUI(t, func(c *config.Config) { c.Audit.Retention = 48 * time.Hour })
	users := []*store.User{seedUser(t, st, testAlice, linkPw), seedUser(t, st, testBob, linkPw)}
	now := time.Now().UTC()
	add := func(user *store.User, id, tool, outcome string, at time.Time) {
		t.Helper()
		if err := st.AppendAudit(t.Context(), &store.AuditEntry{ID: id, UserID: user.ID, KeyID: "k", KeyLabel: "k",
			ToolName: tool, Arguments: "{}", Outcome: outcome, CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	const own = 2*auditPageSize + 3
	for i := range own {
		add(users[0], fmt.Sprintf("a_%03d", i), "own__tool", store.AuditSuccess, now.Add(-time.Duration(i/5)*time.Minute))
	}
	add(users[0], "a_old", "expired__tool", store.AuditSuccess, now.Add(-49*time.Hour))
	add(users[1], "b_1", "foreign__tool", store.AuditFailed, now)
	cookie := login(t, ts, testAlice, linkPw)

	older := regexp.MustCompile(`href="(/portal/audit\?before=[^"]+)"`)
	path, rows, pages := "/portal/audit", 0, 0
	for path != "" {
		body := pageBody(t, ts.URL+path, cookie)
		rows += strings.Count(body, `data-testid="audit-row"`)
		pages++
		if strings.Contains(body, "expired__tool") || strings.Contains(body, "foreign__tool") {
			t.Fatalf("page %d shows an expired entry or another user's", pages)
		}
		if !strings.Contains(body, "Calls of the last 2 days") || !strings.Contains(body, "up to 100 per page") {
			t.Fatalf("page %d does not name the time and the limit", pages)
		}
		if paged := strings.Contains(body, "Newest calls"); paged != (pages > 1) {
			t.Errorf("page %d: link to the newest calls: %v", pages, paged)
		}
		path = ""
		if m := older.FindStringSubmatch(body); m != nil {
			path = html.UnescapeString(m[1])
		}
	}
	if rows != own || pages != 3 {
		t.Errorf("%d rows on %d pages, want %d on 3", rows, pages, own)
	}
	if body := pageBody(t, ts.URL+"/portal/audit", login(t, ts, testBob, linkPw)); !strings.Contains(body, "no answer") {
		t.Error("the page does not show the outcome")
	}
}

func TestInvalidAuditPositionIsRefused(t *testing.T) {
	st, ts := newTestUI(t)
	seedUser(t, st, testAlice, linkPw)
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/portal/audit?before=x", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(login(t, ts, testAlice, linkPw))
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status %d", resp.StatusCode)
	}
}

func TestRetentionLabel(t *testing.T) {
	for d, want := range map[time.Duration]string{720 * time.Hour: "30 days", 48 * time.Hour: "2 days",
		24 * time.Hour: "24h", 49 * time.Hour: "49h", time.Second: "1s"} {
		if got := retentionLabel(d); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}

func pageBody(t *testing.T, address string, cookie *http.Cookie) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, address, nil)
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
		t.Fatalf("status %d, %v", resp.StatusCode, err)
	}
	return string(body)
}

func TestAuditFiltersIdentifyKeysWithoutExposingIDs(t *testing.T) {
	st, ts, g := newTestUIGate(t)
	now := time.Now().UTC()
	owner := seedTwins(t, st, g, now)
	cookie := login(t, ts, testAlice, linkPw)
	keys, err := st.KeysOfUser(t.Context(), owner.ID)
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys: %v, %v", keys, err)
	}
	for i, k := range keys {
		if err := st.AppendAudit(t.Context(), &store.AuditEntry{ID: fmt.Sprintf("a_%d", i), UserID: owner.ID,
			KeyID: k.ID, KeyLabel: k.Label, ToolName: "echo__say", Arguments: fmt.Sprintf("call-%d", i),
			CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	const path = "/portal/audit"
	body := pageBody(t, ts.URL+path, cookie)
	for i, k := range keys {
		re := regexp.MustCompile(`<option value="([^"]+)">claude #` + k.Ref() + `</option>`)
		m := re.FindStringSubmatch(body)
		if len(m) == 0 || strings.Contains(body, k.ID) {
			t.Fatal("expected a choice with the portal reference and no raw key ID")
		}
		status, filtered := postForm(t, ts, cookie, path, url.Values{"key": {m[1]}, "result": {"not_recorded"}})
		if status != http.StatusOK || strings.Count(filtered, `data-testid="audit-row"`) != 1 ||
			!strings.Contains(filtered, fmt.Sprintf("call-%d", i)) {
			t.Errorf("key %d did not select its own recorded call", i)
		}
	}
}

func TestAuditFilterValidation(t *testing.T) {
	st, ts := newTestUI(t)
	seedUser(t, st, testAlice, linkPw)
	cookie := login(t, ts, testAlice, linkPw)
	for name, value := range map[string]string{
		"result": "bogus", "tool": strings.Repeat("*", 1025), "q": strings.Repeat("x", 4097),
	} {
		status, _ := postForm(t, ts, cookie, "/portal/audit", url.Values{name: {value}})
		if status != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, status)
		}
	}
}

func TestAuditFiltersAfterKeyDeletionAndLogExpiry(t *testing.T) {
	st, ts := newTestUI(t)
	user := seedUser(t, st, testAlice, linkPw)
	cookie := login(t, ts, testAlice, linkPw)
	now := time.Now().UTC()
	for i, name := range []string{"recent", "retired"} {
		if err := st.AppendAudit(t.Context(), &store.AuditEntry{
			ID: "a_" + name, UserID: user.ID, KeyID: "private_" + name, KeyLabel: name,
			ToolName: name + "__run", Arguments: "{}", CreatedAt: now.Add(-time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}
	body := pageBody(t, ts.URL+auditPath, cookie)
	key := regexp.MustCompile(`<option value="([^"]+)">retired \(deleted\) #`).FindStringSubmatch(body)
	if len(key) == 0 || strings.Contains(body, "private_retired") {
		t.Fatal("expected an opaque choice for the deleted key")
	}
	form := url.Values{"key": {key[1]}}
	status, filtered := postForm(t, ts, cookie, auditPath, form)
	if status != http.StatusOK || strings.Count(filtered, `data-testid="audit-row"`) != 1 ||
		!strings.Contains(filtered, ">retired__run</span>") {
		t.Fatal("deleted key did not select its own recorded call")
	}
	if _, err := st.DeleteAuditOlderThan(t.Context(), now.Add(-30*time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, stale := range []url.Values{form, {auditServerField: {"retired"}}} {
		status, filtered = postForm(t, ts, cookie, auditPath, stale)
		if status != http.StatusOK || !strings.Contains(filtered, "No calls match these filters.") {
			t.Errorf("%v: stale filter fell back to the full log", stale)
		}
	}
}
