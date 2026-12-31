package webui

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const (
	sampleField     = "sample"      // the arguments of a call to try
	sampleToolField = "sample_tool" // its tool
	checkField      = "check"       // the button for it
	maxSample       = 16 << 10
)

// sampleCall is a call that the user wants to compare with the open form. It is
// never sent.
type sampleCall struct {
	tool, arguments   string
	isFilled, isAsked bool
}

func sampleOf(f url.Values) sampleCall {
	return sampleCall{tool: f.Get(sampleToolField), arguments: f.Get(sampleField), isFilled: f.Has(sampleField),
		isAsked: f.Has(checkField)}
}

// sample returns the part of the form to try a call, nil without conditions.
func (l *whitelist) sample(form *ruleForm, cards []view.RuleConditions) *view.RuleSample {
	out := &view.RuleSample{Arguments: form.sample.arguments}
	for _, c := range cards {
		for _, t := range c.Tools {
			name := c.Server + toolselect.Sep + t.Name
			if !t.Missing && !slices.Contains(out.Tools, name) {
				out.Tools = append(out.Tools, name)
			}
		}
	}
	out.Tool = form.sample.tool
	out.IsGone = !slices.Contains(out.Tools, out.Tool)
	if form.sample.isAsked {
		l.judge(form.rule, out)
		return out
	}
	if len(out.Tools) == 0 {
		return nil
	}
	if out.IsGone {
		out.Tool, out.IsGone = out.Tools[0], false
	}
	if !form.sample.isFilled {
		out.Arguments = exampleFor(cards[0].Conditions)
	}
	return out
}

// refreshExample follows an edited entry only while the sample still contains
// its generated example. Browsers submit textarea line breaks as CRLF.
// The replacement has already been checked to match at least one tool.
func (s *sampleCall) refreshExample(old, next store.ToolPattern, tools []listedTool) {
	name, ok := strings.CutPrefix(s.tool, old.Server+toolselect.Sep)
	if !ok || old.Conditions == "" || !toolselect.Match(old.Pattern, name) {
		return
	}
	if strings.ReplaceAll(s.arguments, "\r\n", "\n") != exampleFor(old.Conditions) {
		return
	}
	if !slices.ContainsFunc(tools, func(t listedTool) bool { return t.Name == name }) {
		s.tool = next.Server + toolselect.Sep + tools[0].Name
	}
	s.arguments = exampleFor(next.Conditions)
}

// exampleFor returns arguments for which the conditions hold.
func exampleFor(text string) string {
	conditions, _ := toolselect.ParseConditions(text)
	args := map[string]string{}
	for _, c := range conditions {
		args[c.Field] = c.Text
		if c.Wildcard {
			args[c.Field] = strings.ReplaceAll(c.Text, toolselect.Any, "example")
		}
	}
	out, _ := json.MarshalIndent(args, "", "  ")
	return string(out)
}

// allowsSample reports whether the rule allows the call as it is.
func (l *whitelist) allowsSample(rule *store.ToolRule, s sampleCall) bool {
	call := view.RuleSample{Tool: s.tool, Arguments: s.arguments}
	l.judge(rule, &call)
	return call.IsAllowed
}

// judge decides like the gate, but with the form instead of the saved rules.
func (l *whitelist) judge(rule *store.ToolRule, out *view.RuleSample) {
	out.IsChecked = true
	switch {
	case out.IsGone:
		out.Reasons = []string{"This tool is not in the list above any more. Choose another one."}
		return
	case len(out.Arguments) > maxSample:
		out.Reasons = []string{"The arguments are too long to try."}
		return
	}
	for i := range l.servers {
		name, ok := strings.CutPrefix(out.Tool, l.servers[i].Name+toolselect.Sep)
		if !ok {
			continue
		}
		for _, t := range l.catalog()[i].tools {
			if t.Name == name {
				l.judgeTool(rule, &l.servers[i], t, out)
			}
		}
	}
	if len(out.Reasons) == 0 {
		out.Reasons = []string{"The tool is not selected."}
	}
}

func (l *whitelist) judgeTool(rule *store.ToolRule, server *upstream.Reachable, t listedTool, out *view.RuleSample) {
	if s := rule.Schedule; s != nil {
		if !s.Active(time.Now()) {
			out.Reasons = append(out.Reasons, "The schedule is outside its window.")
			return
		}
		if s.ReadOnly && !t.readOnly {
			out.Reasons = append(out.Reasons, "The server does not mark this tool read-only.")
			return
		}
	}
	target := store.ToolTarget{Provider: server.Identity, Server: server.Name, Tool: t.Name}
	if allowsAny(rule, target) {
		out.IsAllowed = true
		out.Reasons = append(out.Reasons, "This rule also allows the tool with any arguments.")
	}
	for _, p := range rule.Patterns {
		if p.Conditions == "" || p.Provider != target.Provider || p.Server != target.Server ||
			!toolselect.Match(p.Pattern, t.Name) {
			continue
		}
		conditions, err := toolselect.ParseConditions(p.Conditions)
		if err != nil {
			continue
		}
		holds, why := conditions.Hold(json.RawMessage(out.Arguments), t.Schema)
		if holds {
			out.IsAllowed, why = true, "matches"
		}
		if reason := p.FullName() + ": " + why + "."; !slices.Contains(out.Reasons, reason) {
			out.Reasons = append(out.Reasons, reason)
		}
	}
}
