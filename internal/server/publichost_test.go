package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// TestMCPAnswersAnyHostNameWithAKey uses a loopback listener, as behind a
// reverse proxy on the same host that keeps the Host header.
func TestMCPAnswersAnyHostNameWithAKey(t *testing.T) {
	const token = "mak_public_host"
	s := newTestSrv(t)
	key := &store.Key{ID: "k_host", Kind: store.KeyKindStatic, Label: "l", SecretHash: store.HashSecret(token),
		Upstreams: []string{}, CreatedAt: time.Now().UTC()}
	if err := s.webuiStore().CreateKey(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	ts := srv.URL
	for _, host := range []string{"proxy.local", "other.example", "127.0.0.1", "localhost:8080"} {
		for credential, want := range map[string]int{token: http.StatusOK, "": http.StatusUnauthorized,
			"mak_wrong": http.StatusUnauthorized} {
			body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts+"/mcp", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Host = host
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			if credential != "" {
				req.Header.Set("Authorization", "Bearer "+credential)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != want {
				t.Errorf("host %s, credential %q: status %d, want %d", host, credential, resp.StatusCode, want)
			}
		}
	}
}
