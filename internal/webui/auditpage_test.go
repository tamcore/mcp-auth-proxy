package webui

import (
	"fmt"
	"html"
	"io"
	"net/http"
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
