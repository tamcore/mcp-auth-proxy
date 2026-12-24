package upstream

import (
	"net/url"
	"regexp"
	"slices"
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
	urls := errorURLs(err, nil)
	slices.SortFunc(urls, func(a, b string) int { return len(b) - len(a) })
	for _, u := range urls {
		s = strings.ReplaceAll(s, u, scrubURL(u))
	}
	s = urlPattern.ReplaceAllStringFunc(s, scrubURL)
	s = sessionIDPattern.ReplaceAllString(s, "${1}[redacted]")
	s = sessionIDsQuoted.ReplaceAllString(s, "${1}[redacted]")
	s = bearerPattern.ReplaceAllString(s, "${1}[redacted]")
	return truncate(s, maxLoggedError)
}

// errorURLs collects the URL of every *url.Error in err's tree; schemeless
// ones escape the URL pattern.
func errorURLs(err error, acc []string) []string {
	if err == nil {
		return acc
	}
	if uerr, ok := err.(*url.Error); ok && uerr.URL != "" {
		acc = append(acc, uerr.URL)
	}
	switch e := err.(type) { //nolint:errorlint // walking the tree by hand
	case interface{ Unwrap() []error }:
		for _, inner := range e.Unwrap() {
			acc = errorURLs(inner, acc)
		}
	case interface{ Unwrap() error }:
		acc = errorURLs(e.Unwrap(), acc)
	}
	return acc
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
