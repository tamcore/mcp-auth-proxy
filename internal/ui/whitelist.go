package ui

import (
	"strconv"
	"strings"
)

// WhitelistData feeds whitelist.tmpl. Editor is nil while the form is closed.
type WhitelistData struct {
	Rules          []Rule
	Schedules      []ScheduleRow
	ScheduleEditor *ScheduleEditor
	Editor         *RuleEditor
}

// Rule is a whitelist rule in the list.
type Rule struct {
	ID, Name, Value          string
	ScheduleID, ScheduleName string
	AllKeys                  bool
	Keys                     []RuleKey
	Tools                    []RuleTool
	Patterns                 []RulePattern
	// Conditions are the entries that also depend on the arguments.
	Conditions []RuleConditions
	// Stale says that at least one tool or pattern belongs to a removed or
	// replaced server.
	Stale bool
}

// ToolSummary counts the saved entries, including those grouped by conditions.
// A short list fits in the space of the expanded panel and stays in view.
func (r Rule) ToolSummary() string {
	tools, patterns, groups := len(r.Tools), len(r.Patterns), len(r.Conditions)
	damaged := false
	for _, c := range r.Conditions {
		tools += len(c.Tools)
		patterns += len(c.Patterns)
		damaged = damaged || c.Problem != ""
	}
	if tools+patterns+groups <= 4 {
		return ""
	}
	var parts []string
	add := func(n int, noun string) {
		if n == 0 {
			return
		}
		if n > 1 {
			noun += "s"
		}
		parts = append(parts, strconv.Itoa(n)+" "+noun)
	}
	add(tools, "tool")
	add(patterns, "pattern")
	add(groups, "condition group")
	if patterns > 0 {
		parts = append(parts, "includes future matches")
	}
	if damaged {
		parts = append(parts, "damaged conditions")
	}
	return strings.Join(parts, " · ")
}

// RuleKey is a key of a rule, or a choice in the editor.
type RuleKey struct {
	ID, Label, Ref, Kind string
	Revoked, Selected    bool
}

// RuleTool is a tool of a rule, or a choice in the editor. Value names the
// exact server and the tool in the form. Writes says that the server does not
// call the tool read-only.
type RuleTool struct {
	EditID                    string
	Value, Name               string
	Missing, Selected, Writes bool
	// Covered names the patterns for future tools that also allow the tool with
	// any arguments.
	Covered string

	// The rest is only for a tool with conditions. Optional and Others name the
	// fields of the conditions that a call can leave out, and the fields that
	// they do not compare. Why says why the tool is Missing. AnyValue is the
	// value of the choice of the same tool with any arguments, and IsAny says that
	// the same rule allows it like that.
	Optional, Others, Why, AnyValue string
	IsAny                           bool
	// By lists the patterns with the same conditions that match the tool.
	By []RulePattern
	// Grants are other rules that allow the tool with any arguments.
	Grants []RuleGrant
}

// RuleGrant is another rule of the user. KeyIDs are its keys, separated by
// spaces, or * for all.
type RuleGrant struct{ Rule, Clients, KeyIDs string }

// RuleMisfit is a tool with a matching name that cannot meet the conditions.
type RuleMisfit struct{ Name, Why string }

// RuleConditions is what a rule has for one server and one set of conditions.
// Required and Optional count the tools whose calls always or not always have
// all of the fields.
type RuleConditions struct {
	EditID             string
	Server, Conditions string
	Tools              []RuleTool
	Patterns           []RulePattern
	Excluded           []RuleMisfit
	Problem            string
	Required, Optional int
	Missing            bool
}

// RuleSample is a call that the user can compare with the open form. IsGone says
// that Tool is none of the Tools any more.
type RuleSample struct {
	Tools                []string
	Tool, Arguments      string
	IsChecked, IsAllowed bool
	IsGone               bool
	Reasons              []string
}

// RulePattern is a pattern of a rule or in the editor. Value names it, its exact
// server and the shown Matches in the form. Future says that it also covers
// tools that the server offers later; without it, the pattern is not saved.
type RulePattern struct {
	EditID          string
	Value, Name     string
	Matches         []RuleTool
	Problem         string
	Future, Missing bool
	// Fields names the fields that conditions can use.
	Fields string
}

// Writing counts the matches that are not read-only.
func (p RulePattern) Writing() int {
	n := 0
	for _, t := range p.Matches {
		if t.Writes {
			n++
		}
	}
	return n
}

// RuleServer is a server with its tools in the editor. Problem says why the
// list may be incomplete.
type RuleServer struct {
	Name, Problem string
	Tools         []RuleTool
}

// RuleEditor is the form for one rule; ID is empty for a new one. After a
// refused submission it has the input and the error at its field.
type RuleEditor struct {
	Editing                         *RuleEdit
	ScheduleValue, PreviousSchedule string
	Previewed                       bool
	ID, Name, Value                 string
	AllKeys                         bool
	Keys                            []RuleKey
	Servers                         []RuleServer
	Patterns                        []RulePattern
	PatternText                     string
	Conditions                      []RuleConditions
	Sample                          *RuleSample
	// Warning says what changed in the selection since the user saw it.
	Warning        string
	Field, Message string
}

// Err returns the error of a field, empty for none.
func (e RuleEditor) Err(field string) string {
	if e.Field != field {
		return ""
	}
	return e.Message
}

// RuleEdit is one draft replacement within the open rule. A group shares
// conditions across the checked tools and patterns in Entries.
type RuleEdit struct {
	ID, Server, Text string
	Group, Future    bool
	Entries          []string
}
