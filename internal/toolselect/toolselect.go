// Package toolselect reads and matches tool selectors of whitelist rules, such as
// github__list_*. A selector names one exact server; only the name of the tool
// there can have wildcards.
package toolselect

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

const (
	// Sep separates server and tool in the name that clients call a tool by.
	Sep = "__"
	// Any stands for zero or more characters of a tool name.
	Any = "*"
	// MaxLen bounds the text of a selector, and with it the cost of a match.
	MaxLen = 256
)

// Selector is a parsed selector. Tool is a pattern if it contains Any, and the
// exact name of a tool if not.
type Selector struct{ Server, Tool string }

// String returns the canonical form.
func (s Selector) String() string { return s.Server + Sep + s.Tool }

// IsPattern reports whether a tool part has a wildcard.
func IsPattern(tool string) bool { return strings.Contains(tool, Any) }

// Parse reads a selector for one of these servers. server_* is short for all
// tools of a server. The errors are for the user who wrote the text.
func Parse(text string, servers []string) (Selector, error) {
	text = strings.TrimSpace(text)
	switch {
	case text == "":
		return Selector{}, errors.New("enter a pattern such as github__list_*")
	case len(text) > MaxLen:
		return Selector{}, fmt.Errorf("a pattern has at most %d characters", MaxLen)
	}
	var found []Selector
	for _, server := range servers {
		if tool, ok := strings.CutPrefix(text, server+Sep); ok && tool != "" {
			found = append(found, Selector{server, tool})
		}
	}
	for _, server := range servers {
		if text == server+"_"+Any {
			found = append(found, Selector{server, Any})
		}
	}
	switch {
	case len(found) == 1:
		return found[0], checkTool(found[0].Tool)
	case strings.ContainsAny(text, "()"):
		return Selector{}, errCondition
	case len(found) == 0:
		return Selector{}, errors.New("start with the exact name of one of your servers and two underscores, " +
			"such as github__list_*; the name of the server cannot have a wildcard")
	}
	return Selector{}, fmt.Errorf("the text can mean %s of %s or %s of %s: select the tools in the list instead",
		found[0].Tool, found[0].Server, found[1].Tool, found[1].Server)
}

var errCondition = errors.New("conditions in parentheses are not supported: the pattern was not used")

func checkTool(tool string) error {
	if strings.ContainsAny(tool, "()") {
		return errCondition
	}
	if strings.ContainsFunc(tool, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }) {
		return errors.New("the name of a tool has no spaces: enter one pattern at a time")
	}
	return nil
}

// Match reports whether pattern covers the whole name. Everything but Any is
// literal, also the case. It takes at most len(pattern) times len(name) steps.
func Match(pattern, name string) bool {
	p, n := 0, 0
	star, retry := -1, 0 // the last wildcard, and where its text ends
	for n < len(name) {
		switch {
		case p < len(pattern) && pattern[p] == Any[0]:
			star, retry = p, n
			p++
		case p < len(pattern) && pattern[p] == name[n]:
			p++
			n++
		case star >= 0:
			retry++
			p, n = star+1, retry
		default:
			return false
		}
	}
	return strings.Trim(pattern[p:], Any) == ""
}
