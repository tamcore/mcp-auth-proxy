package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
)

// streamingServer answers a tool call with a stream that write fills.
func streamingServer(t *testing.T, write func(w io.Writer, id string)) *Upstream {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		_, rest, hasID := strings.Cut(body, `"id":`)
		id := rest[:max(0, strings.IndexAny(rest, ",}"))]
		answer := func(result string) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, id, result)
		}
		switch {
		case strings.Contains(body, `"tools/call"`):
			w.Header().Set("Content-Type", "text/event-stream")
			write(w, id)
		case strings.Contains(body, `"tools/list"`):
			answer(`{"tools":[{"name":"a","inputSchema":{"type":"object"}}]}`)
		case strings.Contains(body, `"initialize"`):
			answer(`{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"up","version":"1"}}`)
		case hasID || r.Method != http.MethodPost:
			w.WriteHeader(http.StatusMethodNotAllowed)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	t.Cleanup(ts.Close)
	u := NewFromConfig(config.UpstreamConfig{Name: "up", URL: ts.URL}, nil, ts.Client(), nil)
	t.Cleanup(func() { _ = u.Close() })
	return u
}

func result(id, text string) string {
	return `{"jsonrpc":"2.0","id":` + id + `,"result":{"content":[{"type":"text","text":"` + text + `"}]}}`
}

func TestOversizedEventEndsTheCall(t *testing.T) {
	var sent atomic.Int64
	u := streamingServer(t, func(w io.Writer, _ string) {
		_, _ = io.WriteString(w, "data: ")
		chunk := []byte(strings.Repeat("x", 1<<20))
		for range 4 * (maxResponseBytes >> 20) {
			n, err := w.Write(chunk)
			if sent.Add(int64(n)); err != nil {
				return
			}
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := u.Call(ctx, "a", nil); err == nil || !strings.Contains(err.Error(), "its answer is not valid") {
		t.Fatalf("an event over the limit: %v", err)
	}
	if n := sent.Load(); n > 2*maxResponseBytes {
		t.Errorf("the proxy read %d bytes of the event, want at most about %d", n, maxResponseBytes)
	}
}

func TestLongStreamOfSmallEventsIsNotCut(t *testing.T) {
	u := streamingServer(t, func(w io.Writer, id string) {
		progress := `data: {"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"` +
			strings.Repeat("x", 1<<20) + `"}}` + "\n\n"
		for range maxResponseBytes>>20 + 4 {
			if _, err := io.WriteString(w, progress); err != nil {
				return
			}
		}
		_, _ = io.WriteString(w, "data: "+result(id, "done")+"\n\n")
	})
	res, err := u.Call(t.Context(), "a", nil)
	if err != nil || res.IsError || len(res.Content) != 1 {
		t.Fatalf("a long answer was cut: %+v, %v", res, err)
	}
}

func TestErrorWithTheTypeOfAStreamIsLimited(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusBadGateway)
		chunk := []byte(strings.Repeat("x", 1<<20))
		for range maxResponseBytes>>20 + 1 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	t.Cleanup(ts.Close)
	u := NewFromConfig(config.UpstreamConfig{Name: "up", URL: ts.URL}, nil, ts.Client(), nil)
	resp, err := u.httpClientWithAuth().Post(ts.URL, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, err = io.Copy(io.Discard, resp.Body)
	if _, ok := errors.AsType[*http.MaxBytesError](err); !ok {
		t.Errorf("want the general limit, got %v", err)
	}
}
