package upstream

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestScrubErrorDropsSecrets(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`Post "https://bob:pw@up.example/mcp?token=s3cr3t#x": dial tcp: refused`,
			`Post "https://up.example/…": dial tcp: refused`},
		{`Post "https://up.example/mcp/mak_s3cr3t": EOF`, `Post "https://up.example/…": EOF`},
		{`dial "ws://up.example/?k=s3cr3t" failed`, `dial "ws://up.example/…" failed`},
		{`Post "https://up.example": EOF`, `Post "https://up.example": EOF`},
		{`standalone SSE request failed (session ID: abc-123): EOF`,
			`standalone SSE request failed (session ID: [redacted]): EOF`},
		{`mismatching session IDs "a1" and "b2"`, `mismatching session IDs [redacted]`},
		{`rejected: Authorization: Bearer eyJhbGciOi.x.y`, `rejected: Authorization: Bearer [redacted]`},
		{`sending "ping": Bad Request: No valid session ID provided`,
			`sending "ping": Bad Request: No valid session ID provided`},
	} {
		if got := ScrubError(errors.New(tc.in)); got != tc.want {
			t.Errorf("ScrubError(%q)\n got  %q\n want %q", tc.in, got, tc.want)
		}
	}
	schemeless := fmt.Errorf("upstream up: %w",
		&url.Error{Op: "Post", URL: "up.example/mcp?apikey=s3cr3t", Err: errors.New("unsupported protocol scheme")})
	if got := ScrubError(schemeless); strings.Contains(got, "s3cr3t") || !strings.Contains(got, "Post") {
		t.Fatalf("schemeless URL not scrubbed: %q", got)
	}
	if got := ScrubError(errors.New(strings.Repeat("é", 600))); !utf8.ValidString(got) {
		t.Fatal("truncation split a rune")
	}
	if got := ScrubError(errors.New(strings.Repeat("x", 2000))); len(got) > maxLoggedError+len("…") {
		t.Fatalf("scrubbed error not bounded: %d bytes", len(got))
	}
	if ScrubError(nil) != "" {
		t.Fatal("nil error must scrub to empty")
	}
}
