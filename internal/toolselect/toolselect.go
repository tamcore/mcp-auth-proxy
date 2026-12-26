// Package toolselect reads and matches tool selectors of whitelist rules, such as
// github__list_*(owner="tamcore"). A selector names one exact server; only the
// name of the tool there can have wildcards. Its conditions compare arguments of
// a call.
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
	// MaxLen bounds a selector without its conditions, and with it the cost of a
	// match.
	MaxLen = 256
)

// Selector is a parsed selector. Tool is a pattern if it contains Any, and the
// exact name of a tool if not.
type Selector struct {
	Server, Tool string
	Conditions   Conditions
}

// String returns the canonical form.
func (s Selector) String() string { return s.Server + Sep + s.Tool + s.Conditions.String() }

// IsPattern reports whether a tool part has a wildcard.
func IsPattern(tool string) bool { return strings.Contains(tool, Any) }

// Parse reads a selector for one of these servers. server_* is short for all
// tools of a server. The errors are for the user who wrote the text.
func Parse(text string, servers []string) (Selector, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return Selector{}, errors.New("enter a pattern such as server__list_*")
	}
	type candidate struct{ server, tool, conditions string }
	var found []candidate
	add := func(server, rest string) {
		tool, conditions := cutConditions(rest)
		if tool != "" {
			found = append(found, candidate{server, tool, conditions})
		}
	}
	for _, server := range servers {
		if rest, ok := strings.CutPrefix(text, server+Sep); ok {
			add(server, rest)
		}
	}
	for _, server := range servers {
		if rest, ok := strings.CutPrefix(text, server+"_"+Any); ok && isEndOrConditions(rest) {
			add(server, Any+rest)
		}
	}
	switch len(found) {
	case 1:
		out := Selector{Server: found[0].server, Tool: found[0].tool}
		if len(out.String()) > MaxLen {
			return Selector{}, fmt.Errorf("a pattern has at most %d characters before its conditions", MaxLen)
		}
		if err := checkTool(out.Tool); err != nil {
			return Selector{}, err
		}
		if found[0].conditions == "" {
			return out, nil
		}
		conditions, err := ParseConditions(found[0].conditions)
		if err != nil { // never the pattern without its conditions
			return Selector{}, err
		}
		out.Conditions = conditions
		return out, nil
	case 0:
		return Selector{}, serverError(text, servers)
	}
	return Selector{}, fmt.Errorf("the text can mean %s of %s or %s of %s: select the tools in the list instead",
		found[0].tool, found[0].server, found[1].tool, found[1].server)
}

// serverError suggests a spelling only after exact matching failed. Server names
// can contain Sep, so check every possible split before suggesting one.
func serverError(text string, servers []string) error {
	const advice = "start with the exact name of one of your servers followed by two underscores. " +
		"Server names are case-sensitive and cannot contain wildcards"
	name, _ := cutConditions(text)
	if len(name) > MaxLen {
		return errors.New(advice)
	}
	var hint string
	for i := range name {
		rest := name[i:]
		if rest != "_"+Any && (!strings.HasPrefix(rest, Sep) || rest == Sep) {
			continue
		}
		for _, server := range servers {
			if !strings.EqualFold(name[:i], server) {
				continue
			}
			if hint != "" {
				return errors.New(advice)
			}
			hint = server
		}
	}
	if hint != "" {
		return fmt.Errorf("server names are case-sensitive. Start the pattern with %q", hint+Sep)
	}
	return errors.New(advice)
}

// cutConditions splits what follows the server at the first parenthesis.
func cutConditions(rest string) (tool, conditions string) {
	i := strings.IndexByte(rest, '(')
	if i < 0 {
		return rest, ""
	}
	return strings.TrimRight(rest[:i], " "), rest[i:]
}

func isEndOrConditions(rest string) bool {
	return rest == "" || strings.HasPrefix(strings.TrimLeft(rest, " "), "(")
}

func checkTool(tool string) error {
	if strings.Contains(tool, ")") {
		return errors.New("a closing parenthesis has no opening one")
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
