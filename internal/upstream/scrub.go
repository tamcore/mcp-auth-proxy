package upstream

import (
	"net/url"
	"regexp"
)

const maxLoggedError = 512

var (
	urlPattern       = regexp.MustCompile(`https?://[^\s"'<>]+`)
	sessionIDPattern = regexp.MustCompile(`(?i)(session[ -]ID:\s*)[^\s,)"]+`)
	sessionIDsQuoted = regexp.MustCompile(`(?i)(session IDs?\s+)"[^"]*"(\s+and\s+"[^"]*")?`)
	bearerPattern    = regexp.MustCompile(`(?i)(bearer\s+)\S+`)
)

// ScrubError renders err for the service log without URL credentials, query
// strings, fragments, MCP session IDs, or bearer tokens, bounded in length.
func ScrubError(err error) string {
	if err == nil {
		return ""
	}
	s := urlPattern.ReplaceAllStringFunc(err.Error(), scrubURL)
	s = sessionIDPattern.ReplaceAllString(s, "${1}[redacted]")
	s = sessionIDsQuoted.ReplaceAllString(s, "${1}[redacted]")
	s = bearerPattern.ReplaceAllString(s, "${1}[redacted]")
	if len(s) > maxLoggedError {
		s = s[:maxLoggedError] + "…"
	}
	return s
}

func scrubURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "[url]"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}
