package webui

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// countingDriver counts the statements that reach SQLite.
type countingDriver struct {
	driver.Driver
	n *atomic.Int64
}

func (d countingDriver) Open(name string) (driver.Conn, error) {
	c, err := d.Driver.Open(name)
	return countingConn{c, d.n}, err
}

type countingConn struct {
	driver.Conn
	n *atomic.Int64
}

func (c countingConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.n.Add(1)
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

func (c countingConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	c.n.Add(1)
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}

func (c countingConn) BeginTx(ctx context.Context, o driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, o)
}

// populatedPortal has a user with the given number of keys, each with a
// session, two OAuth servers of which one is linked, and many other accounts,
// each with a key and a link.
// It returns a function that renders the portal, and the statement counter.
func populatedPortal(tb testing.TB, keys, otherUsers int) (render func() string, statements *atomic.Int64) {
	tb.Helper()
	statements = new(atomic.Int64)
	plain, err := sql.Open("sqlite", "")
	if err != nil {
		tb.Fatal(err)
	}
	name := fmt.Sprintf("counting-%p", statements)
	sql.Register(name, countingDriver{plain.Driver(), statements})
	dir := tb.TempDir()
	st, err := store.OpenDriver(tb.Context(), name, filepath.Join(dir, "proxy.db"))
	if err != nil {
		tb.Fatal(err)
	}
	oauth := func(name string) config.UpstreamConfig {
		return config.UpstreamConfig{Name: name, URL: "https://mcp.example/mcp", OAuth: &config.UpstreamOAuthConfig{}}
	}
	_, ts, _, ui := newTestWebUIWith(tb, st, dir, func(c *config.Config) {
		c.Upstreams = append(c.Upstreams, oauth("oauth-a"), oauth("oauth-b"))
	})
	seedKeys(tb, st, testAlice, keys)
	for i := range otherUsers {
		seedKeys(tb, st, fmt.Sprintf("other%d", i), 1)
		linkUpstream(tb, st, fmt.Sprintf("other%d", i), oauth("oauth-b"))
	}
	linkUpstream(tb, st, testAlice, oauth("oauth-a"))
	alice, err := st.UserByName(tb.Context(), testAlice)
	if err != nil {
		tb.Fatal(err)
	}
	cookie := &http.Cookie{Name: SessionCookie, Value: ui.sessions.IssueFor(alice)}
	return func() string {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(tb.Context(), http.MethodGet, ts.URL+"/", nil)
		req.AddCookie(cookie)
		ui.handlePortal(rec, req)
		if rec.Code != http.StatusOK {
			tb.Fatalf("portal: status %d", rec.Code)
		}
		return rec.Body.String()
	}, statements
}

func linkUpstream(tb testing.TB, st *store.Store, user string, c config.UpstreamConfig) {
	tb.Helper()
	now := time.Now().UTC()
	if err := st.SaveUpstreamToken(tb.Context(), &store.UpstreamToken{Upstream: c.Name, UserID: "u_" + user,
		Server: c.TokenServer(), AccessToken: "synthetic", CreatedAt: now, UpdatedAt: now}); err != nil {
		tb.Fatal(err)
	}
}

func seedKeys(tb testing.TB, st *store.Store, user string, keys int) {
	tb.Helper()
	now := time.Now().UTC()
	u := &store.User{ID: "u_" + user, Username: user, PasswordHash: "x", CreatedAt: now}
	if err := st.CreateUser(tb.Context(), u); err != nil {
		tb.Fatal(err)
	}
	for i := range keys {
		id := fmt.Sprintf("k_%s_%d", user, i)
		k := &store.Key{ID: id, Kind: store.KeyKindStatic, Label: fmt.Sprintf("key-of-%s-%d.", user, i),
			SecretHash: id, Upstreams: []string{testEcho}, CreatedAt: now, UserID: &u.ID}
		if err := st.CreateKey(tb.Context(), k); err != nil {
			tb.Fatal(err)
		}
		sess := &store.Session{KeyID: id, Scope: store.AllServers(),
			CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: store.OriginOTP}
		if err := st.GrantSession(tb.Context(), sess, store.Grant{}); err != nil {
			tb.Fatal(err)
		}
	}
}

func TestPortalStatementsDoNotGrowWithKeysOrUsers(t *testing.T) {
	counts := map[string]int64{}
	for _, tc := range []struct{ keys, others int }{{1, 0}, {25, 0}, {250, 0}, {1, 250}, {25, 250}, {250, 250}} {
		render, statements := populatedPortal(t, tc.keys, tc.others)
		statements.Store(0)
		body := render()
		name := fmt.Sprintf("%d keys, %d other users", tc.keys, tc.others)
		counts[name] = statements.Load()
		if n := strings.Count(body, `data-testid="key"`); n != tc.keys || strings.Contains(body, "key-of-other") {
			t.Errorf("%s: %d keys on the page, or one of another user", name, n)
		}
		if n := strings.Count(body, "authorized until"); n != tc.keys {
			t.Errorf("%s: %d open sessions on the page", name, n)
		}
		if strings.Count(body, ">linked<") != 1 || strings.Count(body, ">not linked<") != 1 {
			t.Errorf("%s: the page does not show one linked and one unlinked server", name)
		}
	}
	t.Logf("statements: %v", counts)
	const most = 12
	for name, n := range counts {
		if n > most {
			t.Errorf("%s: %d statements, want at most %d", name, n, most)
		}
	}
}

func BenchmarkPortal(b *testing.B) {
	for _, tc := range []struct{ keys, others int }{{1, 0}, {25, 0}, {250, 0}, {1, 1000}, {25, 1000}, {250, 1000}} {
		b.Run(fmt.Sprintf("keys=%d/others=%d", tc.keys, tc.others), func(b *testing.B) {
			render, statements := populatedPortal(b, tc.keys, tc.others)
			statements.Store(0)
			for b.Loop() {
				render()
			}
			b.ReportMetric(float64(statements.Load())/float64(b.N), "statements/op")
		})
	}
}
