package upstream

import (
	"io"
	"strings"
	"testing"
)

func TestCauseOfAFailedStartIsLoggedWithoutItsText(t *testing.T) {
	u, logs := newStdio(t, modeBroken)
	if _, err := u.Tools(t.Context()); err == nil {
		t.Fatal("a server that exits cannot be used")
	}
	got := string(logs.Bytes())
	if !strings.Contains(got, `"upstream":"child","status":"exit status 3","cause":"network","error_output_lines":2`) {
		t.Errorf("the log does not say how the process ended: %s", got)
	}
	if strings.Contains(got, "SENTINEL") || strings.Contains(got, "ECONN") {
		t.Errorf("the log has text of the server: %s", got)
	}
}

func TestErrorOutputKeepsOnlyACauseAndTheNumberOfLines(t *testing.T) {
	long := strings.Repeat("x", 3*maxReadLine)
	for text, want := range map[string]struct {
		cause string
		lines int
	}{
		"":                                    {unknownCause, 0},
		"\n \n":                               {unknownCause, 0},
		"SENTINEL-4711":                       {unknownCause, 1},
		"sh: npx: command not found\nbye\n":   {missingCause, 2},
		"Error: Cannot find module 'x'":       {missingCause, 1},
		"open /data: Permission denied\n":     {"no permission", 1},
		"listen EADDRINUSE: :::80":            {"address in use", 1},
		"dial tcp: connection refused\n\nend": {"network", 2},
		"no such host\nJavaScript heap out of memory\n": {"out of memory", 2},
		long + "\nENOENT\n" + long:                      {missingCause, 3},
	} {
		o := &errorOutput{}
		for rest := text; rest != ""; { // in small parts, as a pipe can deliver it
			n := min(len(rest), 7)
			if got, err := io.WriteString(o, rest[:n]); err != nil || got != n {
				t.Fatalf("%d bytes, %v", got, err)
			}
			rest = rest[n:]
			if len(o.line) > maxReadLine {
				t.Fatalf("keeps %d bytes", len(o.line))
			}
		}
		if cause, lines := o.summary(); cause != want.cause || lines != want.lines {
			t.Errorf("%.40q: %q and %d lines, want %q and %d", text, cause, lines, want.cause, want.lines)
		}
	}
}
