// Package scrub renders addresses and errors for pages and logs without the
// credentials that they can carry.
package scrub

import (
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

const maxLoggedError = 512

var (
	urlPattern       = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)
	sessionIDPattern = regexp.MustCompile(`(?i)(session[ -]ID:\s*)[^\s,)"]+`)
	sessionIDsQuoted = regexp.MustCompile(`(?i)(session IDs?\s+)"[^"]*"(\s+and\s+"[^"]*")?`)
	bearerPattern    = regexp.MustCompile(`(?i)(bearer\s+)\S+`)
)

// Error renders err for the service log with URLs cut to scheme and
// host, and without MCP session IDs or bearer tokens, bounded in length.
func Error(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	for _, e := range rpcErrors(err, nil) { // the message is text of the server
		s = strings.ReplaceAll(s, e.Message, fmt.Sprintf("RPC error %d", e.Code))
	}
	urls := errorURLs(err, nil)
	slices.SortFunc(urls, func(a, b string) int { return len(b) - len(a) })
	for _, u := range urls {
		s = strings.ReplaceAll(s, u, URL(u))
	}
	return truncate(Text(s), maxLoggedError)
}

// Text cuts URLs to scheme and host, and removes MCP session IDs and bearer
// tokens.
func Text(s string) string {
	s = urlPattern.ReplaceAllStringFunc(s, URL)
	s = sessionIDPattern.ReplaceAllString(s, "${1}[redacted]")
	s = sessionIDsQuoted.ReplaceAllString(s, "${1}[redacted]")
	return bearerPattern.ReplaceAllString(s, "${1}[redacted]")
}

func rpcErrors(err error, acc []*jsonrpc.Error) []*jsonrpc.Error {
	if e, ok := err.(*jsonrpc.Error); ok && e.Message != "" { //nolint:errorlint // walking the tree by hand
		return append(acc, e)
	}
	for _, inner := range unwrapped(err) {
		acc = rpcErrors(inner, acc)
	}
	return acc
}

// unwrapped returns the errors that err wraps directly.
func unwrapped(err error) []error {
	switch e := err.(type) { //nolint:errorlint // walking the tree by hand
	case interface{ Unwrap() []error }:
		return e.Unwrap()
	case interface{ Unwrap() error }:
		return []error{e.Unwrap()}
	}
	return nil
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
	for _, inner := range unwrapped(err) {
		acc = errorURLs(inner, acc)
	}
	return acc
}

// URL keeps scheme and host of an address; path, query, and userinfo can carry
// credentials.
func URL(raw string) string {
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

// Command keeps the name of the program; its folder and arguments can carry
// credentials.
func Command(command []string) string {
	if len(command) == 0 {
		return ""
	}
	return filepath.Base(command[0])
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
