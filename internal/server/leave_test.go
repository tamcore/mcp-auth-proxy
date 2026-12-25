package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestClientThatLeavesEndsTheUpstreamCall(t *testing.T) {
	started, ended := make(chan struct{}), make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(string(body), `"tools/call"`):
			close(started)
			<-r.Context().Done()
			close(ended)
		case strings.Contains(string(body), `"tools/list"`):
			_, _ = io.WriteString(w, rpcAnswer(body, `{"tools":[{"name":"wait","inputSchema":{"type":"object"}}]}`))
		case strings.Contains(string(body), `"initialize"`):
			_, _ = io.WriteString(w, rpcAnswer(body, `{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},`+
				`"serverInfo":{"name":"up","version":"1"}}`))
		case strings.Contains(string(body), `"notifications/`):
			w.WriteHeader(http.StatusAccepted)
		default:
			http.Error(w, "not supported", http.StatusBadRequest)
		}
	}))
	t.Cleanup(up.Close)
	s := newTestSrvLogged(t, nil, func(c *config.Config) {
		c.Upstreams = []config.UpstreamConfig{{Name: "up", URL: up.URL}}
	})
	const token = "mak_leaving"
	key := &store.Key{ID: "k_leaving", Kind: store.KeyKindStatic, Label: "l", SecretHash: store.HashSecret(token),
		Upstreams: []string{"up"}, CreatedAt: time.Now()}
	if err := s.webuiStore().CreateKey(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	if _, err := s.gate.Authorize(t.Context(), key, store.AllServers(), time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	go callTool(ctx, ts.URL+"/mcp", token)
	for _, step := range []struct {
		signal <-chan struct{}
		after  func()
	}{{started, leave}, {ended, func() {}}} {
		select {
		case <-step.signal:
			step.after()
		case <-time.After(5 * time.Second):
			t.Fatal("the call did not start, or did not end after its client left")
		}
	}
}

// rpcAnswer answers the request in body with result.
func rpcAnswer(body []byte, result string) string {
	_, rest, _ := strings.Cut(string(body), `"id":`)
	id := rest[:strings.IndexAny(rest, ",}")]
	return `{"jsonrpc":"2.0","id":` + id + `,"result":` + result + `}`
}

func callTool(ctx context.Context, address, token string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address,
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"up__wait","arguments":{}}}`))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}
