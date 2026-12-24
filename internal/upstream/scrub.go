package upstream

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

const maxLoggedError = 512

var (
	urlPattern       = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)
	sessionIDPattern = regexp.MustCompile(`(?i)(session[ -]ID:\s*)[^\s,)"]+`)
	sessionIDsQuoted = regexp.MustCompile(`(?i)(session IDs?\s+)"[^"]*"(\s+and\s+"[^"]*")?`)
	bearerPattern    = regexp.MustCompile(`(?i)(bearer\s+)\S+`)
)

// ScrubError renders err for the service log with URLs cut to scheme and
// host, and without MCP session IDs or bearer tokens, bounded in length.
func ScrubError(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	var uerr *url.Error
	if errors.As(err, &uerr) && uerr.URL != "" {
		s = strings.ReplaceAll(s, uerr.URL, scrubURL(uerr.URL))
	}
	s = urlPattern.ReplaceAllStringFunc(s, scrubURL)
	s = sessionIDPattern.ReplaceAllString(s, "${1}[redacted]")
	s = sessionIDsQuoted.ReplaceAllString(s, "${1}[redacted]")
	s = bearerPattern.ReplaceAllString(s, "${1}[redacted]")
	return truncate(s, maxLoggedError)
}

// scrubURL keeps scheme and host; path, query, and userinfo can carry
// credentials.
func scrubURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "[url]"
	}
	s := u.Scheme + "://" + u.Host
	if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		s += "/…"
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
