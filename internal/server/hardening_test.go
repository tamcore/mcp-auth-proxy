package server

import (
	"net/http"
	"strings"
	"testing"
)

func TestPagesForbidFramingAndForeignContent(t *testing.T) {
	ts := newTestServer(t)
	resp, err := http.Get(ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	h := resp.Header
	csp := h.Get("Content-Security-Policy")
	if h.Get("X-Frame-Options") != "DENY" || !strings.Contains(csp, "frame-ancestors 'none'") ||
		!strings.Contains(csp, "default-src 'self'") || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %v", h)
	}
}

func TestCrossSitePostsAreRejectedExceptClientEndpoints(t *testing.T) {
	ts := newTestServer(t)
	post := func(path string) int {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(""))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Origin", "https://evil.example")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for _, path := range []string{"/portal/key", "/portal/pending/c1/approve", "/portal/pending/c1/approve-all"} {
		if code := post(path); code != http.StatusForbidden {
			t.Fatalf("cross-site POST to %s: %d, want 403", path, code)
		}
	}
	for _, path := range []string{"/oauth/token", "/mcp"} {
		if code := post(path); code == http.StatusForbidden {
			t.Fatalf("%s must accept cross-origin clients, got 403", path)
		}
	}
}

// TestFormsWithoutFetchMetadata has the headers of a browser on a plain http
// address that is not loopback.
func TestFormsWithoutFetchMetadata(t *testing.T) {
	ts := newTestServer(t)
	for origin, want := range map[string]int{
		"http://proxy.lan:8080": http.StatusUnauthorized, // reaches the password check
		"http://evil.example":   http.StatusForbidden,
		"null":                  http.StatusForbidden,
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/login",
			strings.NewReader("username=a&password=b"))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "proxy.lan:8080"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("origin %s: status %d, want %d", origin, resp.StatusCode, want)
		}
		if policy := resp.Header.Get("Referrer-Policy"); policy != "same-origin" {
			t.Errorf("referrer policy %q", policy)
		}
	}
}
