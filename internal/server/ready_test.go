package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func opsStatus(t *testing.T, s *Server, path string) int {
	t.Helper()
	rec := httptest.NewRecorder()
	s.OpsHandler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
	return rec.Code
}

func TestReadyNeedsAReadableDatabase(t *testing.T) {
	s := newTestSrv(t)
	if code := opsStatus(t, s, "/readyz"); code != http.StatusOK {
		t.Fatalf("a healthy database: status %d", code)
	}
	path := filepath.Join(s.cfg.StateDir, "proxy.db")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, info.Size()), 0o600); err != nil { // the open file is damaged
		t.Fatal(err)
	}
	if code := opsStatus(t, s, "/readyz"); code != http.StatusServiceUnavailable {
		t.Errorf("a damaged database: status %d, want 503", code)
	}
	if code := opsStatus(t, s, "/healthz"); code != http.StatusOK {
		t.Errorf("/healthz depends on the database: status %d", code)
	}
}

func TestReadyWaitsForAShortWrite(t *testing.T) {
	s := newTestSrv(t)
	conn, err := s.webuiStore().DB().Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(200*time.Millisecond, func() { _ = conn.Close() })
	if code := opsStatus(t, s, "/readyz"); code != http.StatusOK {
		t.Errorf("busy for a moment: status %d", code)
	}
	if conn, err = s.webuiStore().DB().Conn(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	start := time.Now()
	if code := opsStatus(t, s, "/readyz"); code != http.StatusServiceUnavailable || time.Since(start) > 5*time.Second {
		t.Errorf("blocked: status %d after %v, want 503 in time", code, time.Since(start))
	}
}
