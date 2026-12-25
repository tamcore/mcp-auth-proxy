package webui

import (
	"strings"
	"testing"
	"time"
	"unicode"
)

func FuzzSafeNext(f *testing.F) {
	for _, s := range []string{"/", "/portal", "//evil", "/\\evil", "https://evil", "", "javascript:x",
		"/\t/evil", "/\r\n/evil", "/a\\b", "/a\x00", "/a\x7f", "/a?b=c%5Cd"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, next string) {
		got := safeNext(next)
		if !strings.HasPrefix(got, "/") || strings.HasPrefix(got, "//") || strings.HasPrefix(got, "/\\") {
			t.Fatalf("safeNext(%q) = %q leaves the site", next, got)
		}
		if strings.Contains(got, "\\") || strings.ContainsFunc(got, unicode.IsControl) {
			t.Fatalf("safeNext(%q) = %q has characters that browsers read in another way", next, got)
		}
		if got != next && got != "/" {
			t.Fatalf("safeNext(%q) = %q is neither the path nor the start page", next, got)
		}
	})
}

func FuzzSessionVerify(f *testing.F) {
	s := NewSessions([]byte("0123456789abcdef0123456789abcdef"), func() time.Time { return time.Unix(1_800_000_000, 0) })
	f.Add(s.Issue("alice"))
	f.Add("YWxpY2U.1800086400.00")
	f.Add("..")
	f.Fuzz(func(t *testing.T, cookie string) {
		name, ok := s.Verify(cookie)
		if ok && s.Issue(name) != cookie {
			t.Fatalf("accepted a cookie the signer never issued: %q", cookie)
		}
	})
}
