package upstream

import (
	"errors"
	"strings"
	"testing"
)

func TestScrubErrorDropsSecrets(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`Post "https://bob:pw@up.example/mcp?token=s3cr3t#x": dial tcp: refused`,
			`Post "https://up.example/mcp": dial tcp: refused`},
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
	if got := ScrubError(errors.New(strings.Repeat("x", 2000))); len(got) > maxLoggedError+len("…") {
		t.Fatalf("scrubbed error not bounded: %d bytes", len(got))
	}
	if ScrubError(nil) != "" {
		t.Fatal("nil error must scrub to empty")
	}
}
