package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/version"
)

func testConfigFile(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	cfg := "base_url: http://127.0.0.1:8080\nstate_dir: " + dir + "\n" +
		"upstreams:\n  - name: echo\n    command: [\"true\"]\n"
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MCP_PROXY_CONFIG", p)
}

func runKeyCmd(t *testing.T, args ...string) string {
	t.Helper()
	c := newKeyCmd()
	buf := &bytes.Buffer{}
	c.SetOut(buf)
	c.SetErr(buf)
	c.SetArgs(args)
	if err := c.Execute(); err != nil {
		t.Fatalf("key %v: %v (%s)", args, err, buf.String())
	}
	return buf.String()
}

func TestKeyCreateListRevoke(t *testing.T) {
	testConfigFile(t)
	out := runKeyCmd(t, "create", "--label", "laptop", "--json")
	var m map[string]string
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if !strings.HasPrefix(m["token"], "mak_") {
		t.Fatalf("token prefix: %q", m["token"])
	}
	if strings.Contains(m["token"], strings.TrimPrefix(m["id"], "k_")) {
		t.Fatal("the public key ID repeats part of the token")
	}
	if !strings.Contains(m["mcp_url"], "/mcp/"+m["token"]) {
		t.Fatalf("mcp url: %q", m["mcp_url"])
	}
	if !strings.HasSuffix(m["mcp_endpoint"], "/mcp") {
		t.Fatalf("mcp endpoint: %q", m["mcp_endpoint"])
	}
	list := runKeyCmd(t, "list")
	if !strings.Contains(list, m["id"]) || !strings.Contains(list, "laptop") {
		t.Fatalf("list: %q", list)
	}
	if strings.Contains(list, m["token"]) {
		t.Fatal("list must never print token material")
	}
	runKeyCmd(t, "revoke", m["id"])
	list = runKeyCmd(t, "list")
	if !strings.Contains(list, "revoked") {
		t.Fatalf("after revoke: %q", list)
	}
}

func TestVersionCommand(t *testing.T) {
	oldV, oldC := version.Version, version.Commit
	version.Version, version.Commit = "v1.2.3", "abc123"
	t.Cleanup(func() { version.Version, version.Commit = oldV, oldC })
	c := newVersionCmd()
	buf := &bytes.Buffer{}
	c.SetOut(buf)
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "v1.2.3") || !strings.Contains(buf.String(), "abc123") {
		t.Fatalf("version output: %q", buf.String())
	}
}

func TestHTTPServersBoundSlowClients(t *testing.T) {
	s := newHTTPServer(":0", http.NotFoundHandler())
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.IdleTimeout <= 0 {
		t.Fatalf("a slow client could hold a connection forever: %+v", s)
	}
	if s.WriteTimeout != 0 {
		t.Fatal("a WriteTimeout would cut streamed MCP responses")
	}
}

type brokenPipe struct{}

func (brokenPipe) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestKeyCreateFailsWhenTheTokenCannotBeShown(t *testing.T) {
	for _, args := range [][]string{{"create", "--label", "x"}, {"create", "--label", "x", "--json"}} {
		testConfigFile(t)
		c := newKeyCmd()
		c.SetOut(brokenPipe{})
		c.SetErr(&bytes.Buffer{})
		c.SetArgs(args)
		err := c.Execute()
		if err == nil || !strings.Contains(err.Error(), "revoke") || !strings.Contains(err.Error(), "k_") {
			t.Fatalf("%v: a lost token must fail and name the key to revoke: %v", args, err)
		}
		if strings.Contains(err.Error(), "mak_") {
			t.Fatalf("the error must not carry the token: %v", err)
		}
	}
}

func TestKeyCreateStoresOnlyAChosenTTL(t *testing.T) {
	testConfigFile(t)
	for _, tc := range []struct {
		args    []string
		printed string
		stored  int64
	}{
		{nil, "8h0m0s", 0},
		{[]string{"--ttl", "90m"}, "1h30m0s", 5400},
	} {
		out := runKeyCmd(t, append(strings.Fields("create --json --label=l"), tc.args...)...)
		var m map[string]string
		if err := json.Unmarshal([]byte(out), &m); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load("")
		if err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(t.Context(), filepath.Join(cfg.StateDir, "proxy.db"))
		if err != nil {
			t.Fatal(err)
		}
		key, err := st.KeyByID(t.Context(), m["id"])
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		if m["session_ttl"] != tc.printed || key.TTLSeconds != tc.stored {
			t.Errorf("%v: printed %s, stored %d s, want %s and %d", tc.args, m["session_ttl"], key.TTLSeconds,
				tc.printed, tc.stored)
		}
	}
}
