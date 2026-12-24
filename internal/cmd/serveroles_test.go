package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// serveOnce runs a full start with the config and stops once it listens.
func serveOnce(t *testing.T, dir string, users, admins []string) {
	t.Helper()
	addr := freeAddr(t)
	cfg := fmt.Sprintf("base_url: http://%s\nlisten_addr: %s\nops_listen_addr: %s\nstate_dir: %s\n"+
		"users: [%s]\nadmins: [%s]\nupstreams:\n  - name: echo\n    command: [\"true\"]\n",
		addr, addr, freeAddr(t), dir, strings.Join(users, ", "), strings.Join(admins, ", "))
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MCP_PROXY_CONFIG", path)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	c := newServeCmd()
	c.SetArgs([]string{})
	go func() { done <- c.ExecuteContext(ctx) }()
	waitListening(t, addr)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestServeAppliesTheConfiguredAdmins(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	const alice, bob = "alice", "bob"
	for _, tc := range []struct{ users, admins []string }{
		{[]string{alice, bob}, []string{alice}},
		{[]string{bob}, []string{bob}},
		{[]string{alice, bob}, []string{bob}},
		{[]string{alice, bob}, []string{alice, bob}},
	} {
		serveOnce(t, dir, tc.users, tc.admins)
		st, err := store.Open(t.Context(), filepath.Join(dir, "proxy.db"))
		if err != nil {
			t.Fatal(err)
		}
		users, err := st.ListUsers(t.Context())
		_ = st.Close()
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, u := range users {
			if u.Admin {
				got = append(got, u.Username)
			}
		}
		if !slices.Equal(got, tc.admins) {
			t.Fatalf("users %v, admins %v: stored admins %v", tc.users, tc.admins, got)
		}
	}
}
