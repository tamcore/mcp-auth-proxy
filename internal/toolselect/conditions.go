package toolselect

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// maxConditions and maxExpression bound the conditions of one selector.
	maxConditions = 8
	maxExpression = 2048
	// maxValue is the longest argument that a wildcard is compared with. It
	// bounds the cost, which grows with both lengths.
	maxValue = 16 << 10
)

// Condition compares one argument of a call: with the exact text, or with a
// pattern if Wildcard is set.
type Condition struct {
	Field, Text string
	Wildcard    bool
}

// Conditions of one selector must all hold for the same call. The zero value has
// none.
type Conditions []Condition

// String returns the canonical form, sorted by field; empty without conditions.
func (c Conditions) String() string {
	if len(c) == 0 {
		return ""
	}
	parts := make([]string, len(c))
	for i, cond := range c {
		parts[i] = cond.Field + cond.operator() + quote(cond.Text)
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

// Fields names the fields without what they are compared with, for logs.
func (c Conditions) Fields() string {
	names := make([]string, len(c))
	for i, cond := range c {
		names[i] = cond.Field
	}
	return strings.Join(names, ", ")
}

func (c Condition) operator() string {
	if c.Wildcard {
		return "~="
	}
	return "="
}

func (c Condition) holds(value string) bool {
	if !c.Wildcard {
		return value == c.Text
	}
	return len(value) <= maxValue && Match(c.Text, value)
}

// quote returns a JSON string in which every character can be seen: two texts
// that look the same could otherwise differ, for example in the kind of a space.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			for _, unit := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&b, `\u%04x`, unit)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

var errTooLong = fmt.Errorf("the conditions must be valid text with at most %d characters", maxExpression)

// ParseConditions reads the canonical or a hand-written form with its
// parentheses, for example (owner="tamcore", repo~="mcp-*").
func ParseConditions(text string) (Conditions, error) {
	if len(text) > maxExpression || !utf8.ValidString(text) {
		return nil, errTooLong
	}
	p := &conditionParser{rest: text}
	if !p.take("(") {
		return nil, errors.New("conditions start with a parenthesis")
	}
	var out Conditions
	for {
		c, err := p.condition()
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(out, func(o Condition) bool { return strings.EqualFold(o.Field, c.Field) }) {
			return nil, fmt.Errorf("the field %s has more than one condition", c.Field)
		}
		if out = append(out, c); len(out) > maxConditions {
			return nil, fmt.Errorf("a pattern can have at most %d conditions", maxConditions)
		}
		if p.take(",") {
			continue
		}
		if !p.take(")") {
			return nil, errors.New("separate conditions with a comma and close the parenthesis")
		}
		break
	}
	if p.space(); p.rest != "" {
		return nil, errors.New("nothing can follow the closing parenthesis")
	}
	slices.SortFunc(out, func(a, b Condition) int { return strings.Compare(a.Field, b.Field) })
	if len(out.String()) > maxExpression { // it is stored in this form
		return nil, errTooLong
	}
	return out, nil
}

type conditionParser struct{ rest string }

func (p *conditionParser) space() { p.rest = strings.TrimLeft(p.rest, " \t\r\n") }

func (p *conditionParser) take(token string) bool {
	p.space()
	rest, ok := strings.CutPrefix(p.rest, token)
	p.rest = rest
	return ok
}

func (p *conditionParser) condition() (Condition, error) {
	p.space()
	n := 0
	for n < len(p.rest) && isFieldChar(p.rest[n]) {
		n++
	}
	if n == 0 {
		return Condition{}, errors.New(`a condition has the form field="text" or field~="pattern"`)
	}
	c := Condition{Field: p.rest[:n]}
	p.rest = p.rest[n:]
	switch {
	case p.take("~="):
		c.Wildcard = true
	case p.take("="):
	default:
		return c, fmt.Errorf("after the field %s, use = for exactly this text or ~= for a pattern with *", c.Field)
	}
	var err error
	c.Text, err = p.quoted()
	if err != nil {
		return c, fmt.Errorf("the text for %s %w", c.Field, err)
	}
	return c, nil
}

func isFieldChar(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("_-.$", b) >= 0
}

// quoted reads a JSON string.
func (p *conditionParser) quoted() (string, error) {
	p.space()
	if !strings.HasPrefix(p.rest, `"`) {
		return "", errors.New("must be in double quotes")
	}
	end := 1
	for end < len(p.rest) && p.rest[end] != '"' {
		if p.rest[end] == '\\' {
			end++
		}
		end++
	}
	if end >= len(p.rest) {
		return "", errors.New("has no closing quote")
	}
	var out string
	// A broken escape such as \ud800 decodes to the replacement character.
	if err := json.Unmarshal([]byte(p.rest[:end+1]), &out); err != nil || strings.ContainsRune(out, utf8.RuneError) {
		return "", errors.New("has an escape that is not valid in JSON")
	}
	p.rest = p.rest[end+1:]
	return out, nil
}
