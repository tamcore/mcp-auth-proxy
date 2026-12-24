package ui

// WhitelistData feeds whitelist.tmpl. Editor is nil while the form is closed.
type WhitelistData struct {
	Rules  []Rule
	Editor *RuleEditor
}

// Rule is a whitelist rule in the list.
type Rule struct {
	ID, Name string
	AllKeys  bool
	Keys     []RuleKey
	Tools    []RuleTool
	// Stale says that at least one tool belongs to a removed or replaced server.
	Stale bool
}

// RuleKey is a key of a rule, or a choice in the editor.
type RuleKey struct {
	ID, Label, Ref, Kind string
	Revoked, Selected    bool
}

// RuleTool is a tool of a rule, or a choice in the editor. Value names the
// exact server and the tool in the form.
type RuleTool struct {
	Value, Name       string
	Missing, Selected bool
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
	ID, Name       string
	AllKeys        bool
	Keys           []RuleKey
	Servers        []RuleServer
	Field, Message string
}

// Err returns the error of a field, empty for none.
func (e RuleEditor) Err(field string) string {
	if e.Field != field {
		return ""
	}
	return e.Message
}
