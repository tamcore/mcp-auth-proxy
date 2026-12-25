package upstream

import (
	"bytes"
	"strings"
	"sync"
)

// maxReadLine bounds how much of a line is searched for a cause.
const maxReadLine = 8 << 10

const (
	unknownCause = "unknown"
	missingCause = "missing program, file or module"
)

// causeOf finds a known cause in a line in lower case.
func causeOf(line string) string {
	for _, known := range []struct {
		cause string
		signs []string
	}{
		{missingCause, []string{"no such file", "command not found", "cannot find module",
			"modulenotfounderror", "enoent"}},
		{"no permission", []string{"permission denied", "operation not permitted", "eacces"}},
		{"address in use", []string{"address already in use", "eaddrinuse"}},
		{"network", []string{"connection refused", "econnrefused", "no such host", "enotfound", "i/o timeout", "etimedout"}},
		{"out of memory", []string{"out of memory"}},
	} {
		for _, sign := range known.signs {
			if strings.Contains(line, sign) {
				return known.cause
			}
		}
	}
	return unknownCause
}

// errorOutput reads the error output of a stdio server. It is text of the server
// and can have secrets, so it keeps only a known cause and the number of lines.
type errorOutput struct {
	mu    sync.Mutex
	line  []byte
	lines int
	cause string // the last known one
}

func (o *errorOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for rest := p; len(rest) > 0; {
		part, after, ended := bytes.Cut(rest, []byte{'\n'})
		o.line = append(o.line, part[:min(len(part), maxReadLine-len(o.line))]...)
		if ended {
			o.endLine()
		}
		rest = after
	}
	return len(p), nil
}

func (o *errorOutput) endLine() {
	line := bytes.ToLower(bytes.TrimSpace(o.line))
	o.line = o.line[:0]
	if len(line) == 0 {
		return
	}
	o.lines++
	if cause := causeOf(string(line)); cause != unknownCause {
		o.cause = cause
	}
}

// summary returns the cause and the number of lines, with an unfinished one.
func (o *errorOutput) summary() (cause string, lines int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.endLine()
	if o.cause == "" {
		return unknownCause, o.lines
	}
	return o.cause, o.lines
}
