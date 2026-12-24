package webui

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

func TestFormatTTL(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "0s", 90 * time.Second: "1m30s", 70 * time.Second: "1m10s", time.Minute: "1m", 90 * time.Minute: "1h30m",
		8 * time.Hour: "8h", time.Hour + 5*time.Second: "1h5s", time.Hour + 20*time.Minute + 50*time.Second: "1h20m50s",
		168 * time.Hour: "168h", 720 * time.Hour: "720h", 1500 * time.Millisecond: "1.5s",
		500 * time.Millisecond: "500ms", 8*time.Hour + 250*time.Millisecond: "8h250ms", 61500 * time.Millisecond: "1m1.5s",
	} {
		got := view.FormatDuration(d)
		if got != want {
			t.Errorf("view.FormatDuration(%v) = %q, want %q", d, got, want)
		}
		if back, err := time.ParseDuration(got); err != nil || back != d {
			t.Errorf("%q reads back as %v, %v; want %v", got, back, err, d)
		}
	}
}

func TestEverySupportedTTLRoundTrips(t *testing.T) {
	for d := minKeyTTL; d <= maxKeyTTL; d += time.Second {
		s := view.FormatDuration(d)
		if got, err := parseKeyTTL(s); err != nil || got != int64(d/time.Second) {
			t.Fatalf("%v renders as %q, which reads as %d, %v", d, s, got, err)
		}
	}
}

func TestFractionalSecondsAreRefused(t *testing.T) {
	for _, in := range []string{"90.5s", "1m0.001s"} {
		if got, err := parseKeyTTL(in); err == nil {
			t.Errorf("parseKeyTTL(%q) = %d, want an error", in, got)
		}
	}
	if got, err := parseKeyTTL("1.5h"); err != nil || got != 5400 {
		t.Errorf("parseKeyTTL(1.5h) = %d, %v; want 5400", got, err)
	}
}

func TestPagesShowConfiguredDurationsExactly(t *testing.T) {
	for _, tc := range []struct {
		ttl, retention         time.Duration
		wantTTL, wantRetention string
	}{
		{90 * time.Second, 720 * time.Hour, "1m30s", "30 days"},
		{8*time.Hour + 1500*time.Millisecond, 500 * time.Millisecond, "8h1.5s", "500ms"},
	} {
		st, ts := newTestUI(t, func(c *config.Config) { c.SessionTTL, c.Audit.Retention = tc.ttl, tc.retention })
		admin := seedUser(t, st, testAlice, linkPw)
		if _, err := st.EnsureConfigUsers(t.Context(), []string{testAlice}, []string{testAlice}, time.Now()); err != nil {
			t.Fatal(err)
		}
		key := &store.Key{ID: "k_1", Kind: store.KeyKindStatic, Label: "k", SecretHash: "h",
			Upstreams: []string{testEcho}, CreatedAt: time.Now().UTC(), UserID: &admin.ID}
		if err := st.CreateKey(t.Context(), key); err != nil {
			t.Fatal(err)
		}
		cookie := login(t, ts, testAlice, linkPw)
		for path, want := range map[string]string{
			"/":             "session " + tc.wantTTL + " (default)",
			"/admin":        "Recorded tool calls (last " + tc.wantRetention + ")",
			"/portal/audit": tc.wantRetention,
		} {
			req, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.AddCookie(cookie)
			resp, err := noRedirectClient().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || !strings.Contains(string(body), want) {
				t.Errorf("%s does not show %q (status %d, %v)", path, want, resp.StatusCode, err)
			}
		}
	}
}
