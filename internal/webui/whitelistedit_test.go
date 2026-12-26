package webui

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const (
	listRefsTool = "list_refs"
	writeRefTool = "write_ref"
	firstRepo    = `(repo="one")`
	nextRepo     = `(repo="two")`
)

func editFixture() (*whitelist, store.ToolPattern) {
	p := store.ToolPattern{Provider: "primary", Server: "Github", Pattern: "read", Conditions: firstRepo}
	l := &whitelist{
		servers: []upstream.Reachable{{Name: p.Server, Identity: p.Provider}},
		sign:    func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) },
	}
	schema := toolselect.ReadSchema(json.RawMessage(`{"properties":{"repo":{"type":"string"}}}`))
	extra := toolselect.ReadSchema(json.RawMessage(`{"properties":{"repo":{"type":"string"},"ref":{"type":"string"}}}`))
	l.catalog = func() []listing {
		return []listing{{tools: []listedTool{
			{Name: p.Pattern, Schema: extra},
			{Name: writeRefTool, Schema: schema},
			{Name: listRefsTool, Schema: schema},
		}}}
	}
	return l, p
}

func TestEditOnlyCheckedEntriesOfOneGroup(t *testing.T) {
	l, p := editFixture()
	other := exactly(p, listRefsTool)
	other.Conditions = `(repo="three")`
	wild := exactly(p, "w*")
	old := []store.ToolPattern{p, wild, other}
	form := &ruleForm{rule: &store.ToolRule{Patterns: slices.Clone(old)}, shown: []store.ToolPattern{wild}}
	id := l.editID(exactly(p, ""))
	open := l.editEntry(form, url.Values{editEntryField: {id}})
	if open.editing == nil || open.editing.Text != firstRepo || !slices.Equal(form.rule.Patterns, old) {
		t.Fatal("opening the editor must keep the selection and prefill the conditions")
	}
	apply := url.Values{editingField: {id}, replacementField: {nextRepo}}
	got := l.editEntry(open, apply)
	p.Conditions, wild.Conditions = nextRepo, nextRepo
	if got.invalid != nil || got.editing != nil || len(got.shown) != 0 ||
		!slices.Equal(got.rule.Patterns, []store.ToolPattern{p, wild, other}) || !slices.Equal(form.rule.Patterns, old) {
		t.Fatalf("unexpected replacement: %+v", got)
	}
}

func TestEntryEditFailsAsAUnit(t *testing.T) {
	l, p := editFixture()
	old := []store.ToolPattern{p, exactly(p, writeRefTool)}
	sample := sampleCall{tool: p.Server + toolselect.Sep + p.Pattern, arguments: exampleFor(firstRepo), isFilled: true}
	id, one := l.editID(exactly(p, "")), l.editID(p)
	for _, tc := range []struct{ id, text string }{
		{id, ""}, {id, "(bad)"}, {id, `(ref="main")`}, // ref fits only the first tool
		{one, "Github__read"}, {one, "Github__*" + nextRepo}, {one, "Github__absent" + nextRepo},
		{one, "elsewhere__read" + nextRepo}, {"stale", nextRepo},
	} {
		form := &ruleForm{rule: &store.ToolRule{Patterns: slices.Clone(old)}, sample: sample}
		got := l.editEntry(form, url.Values{editingField: {tc.id}, replacementField: {tc.text}})
		if got.invalid == nil || !slices.Equal(got.rule.Patterns, old) || len(got.rule.Tools) != 0 || got.sample != sample {
			t.Errorf("invalid edit %q changed the rule or showed no error", tc.text)
		}
	}
	l.servers[0].Identity = "new link"
	form := &ruleForm{rule: &store.ToolRule{Patterns: slices.Clone(old)}}
	got := l.editEntry(form, url.Values{editingField: {id}, replacementField: {nextRepo}})
	if got.invalid == nil || !slices.Equal(got.rule.Patterns, old) {
		t.Error("edited a replaced provider")
	}
}

func TestEditRefreshesOnlyTheAffectedExample(t *testing.T) {
	l, p := editFixture()
	prefix := p.Server + toolselect.Sep
	read, write := prefix+p.Pattern, prefix+writeRefTool
	old, next := exampleFor(firstRepo), exampleFor(nextRepo)
	posted := strings.ReplaceAll(old, "\n", "\r\n")
	other := exactly(p, listRefsTool)
	other.Conditions = `(repo="three")`
	for _, tc := range []struct {
		name, pattern, replacement, tool, input, wantTool, wantInput string
	}{
		{"shared conditions", "", nextRepo, read, posted, read, next},
		{"one tool", p.Pattern, read + nextRepo, read, old, read, next},
		{"change the tool", p.Pattern, write + nextRepo, read, posted, write, next},
		{"narrower pattern", "*", prefix + "w*" + nextRepo, read, posted, write, next},
		{"keep matching tool", "*", prefix + "*" + nextRepo, write, old, write, next},
		{"another tool", writeRefTool, write + nextRepo, read, posted, read, posted},
		{"custom JSON formatting", "", nextRepo, read, `{"repo":"one"}`, read, `{"repo":"one"}`},
		{"empty user input", "", nextRepo, read, "", read, ""},
		{"unfinished JSON", "", nextRepo, read, "{", read, "{"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := exactly(p, tc.pattern)
			entries := []store.ToolPattern{other, p, exactly(p, writeRefTool)}
			if toolselect.IsPattern(tc.pattern) {
				entries = []store.ToolPattern{other, target}
			}
			form := &ruleForm{rule: &store.ToolRule{Patterns: entries},
				sample: sampleCall{tool: tc.tool, arguments: tc.input, isFilled: true}}
			got := l.editEntry(form, url.Values{editingField: {l.editID(target)}, replacementField: {tc.replacement}})
			if got.invalid != nil || got.sample.tool != tc.wantTool || got.sample.arguments != tc.wantInput {
				t.Errorf("unexpected sample after edit: %+v", got.sample)
			}
			if tc.wantInput == next && !l.allowsSample(got.rule, got.sample) {
				t.Error("the edited rule does not allow the refreshed example")
			}
		})
	}
}

func TestEditKeepsAnExampleThatStillMatches(t *testing.T) {
	entry := func(server, pattern, conditions string) store.ToolPattern {
		return store.ToolPattern{Provider: server, Server: server, Pattern: pattern, Conditions: conditions}
	}
	const open, example = `(state="open")`, `(state="example")`
	for name, tc := range map[string]struct {
		tool, conditions string
		entries          []store.ToolPattern // the first one is edited
		replacement      string
	}{
		"value of an enum": {"forge__read", open,
			[]store.ToolPattern{entry("forge", "read", open)}, `forge__read(state~="o*")`},
		"entry that stays": {"forge__find", example,
			[]store.ToolPattern{entry("forge", "f*", `(state~="*")`), entry("forge", "find", example)}, `forge__w*(state~="*")`},
		"server with a longer name": {"forge__team__list", example,
			[]store.ToolPattern{entry("forge", "*", example), entry("forge__team", "list", example)}, `forge__*(state="next")`},
	} {
		t.Run(name, func(t *testing.T) {
			l := enumFixture()
			sample := sampleCall{tool: tc.tool, arguments: exampleFor(tc.conditions), isFilled: true}
			form := &ruleForm{rule: &store.ToolRule{Patterns: tc.entries}, sample: sample}
			got := l.editEntry(form, url.Values{editingField: {l.editID(tc.entries[0])}, replacementField: {tc.replacement}})
			if got.invalid != nil || got.sample != sample {
				t.Errorf("the example changed to %+v, error %+v", got.sample, got.invalid)
			}
		})
	}
}

// enumFixture has a server whose name starts with the name of the other one.
func enumFixture() *whitelist {
	text := toolselect.ReadSchema(json.RawMessage(`{"properties":{"state":{"type":"string"}}}`))
	enum := toolselect.ReadSchema(json.RawMessage(`{"properties":{"state":{"type":"string","enum":["open","closed"]}}}`))
	tool := func(name string, schema toolselect.Schema) listedTool {
		return listedTool{Name: name, Schema: schema}
	}
	server := func(name string) upstream.Reachable {
		return upstream.Reachable{Name: name, Identity: name}
	}
	return &whitelist{
		servers: []upstream.Reachable{server("forge"), server("forge__team")},
		sign:    func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) },
		catalog: func() []listing {
			return []listing{
				{tools: []listedTool{tool("read", enum), tool("find", text), tool("write", text)}},
				{tools: []listedTool{tool("list", text)}},
			}
		},
	}
}

func TestEditOneToolDoesNotChangeTheRest(t *testing.T) {
	l, p := editFixture()
	sibling := exactly(p, writeRefTool)
	changed := p
	changed.Conditions = nextRepo
	for _, old := range [][]store.ToolPattern{{p, sibling}, {p, sibling, changed}} {
		form := &ruleForm{rule: &store.ToolRule{Patterns: old}}
		got := l.editEntry(form, url.Values{editingField: {l.editID(p)}, replacementField: {changed.FullName()}})
		if got.invalid != nil || !slices.Equal(got.rule.Patterns, []store.ToolPattern{changed, sibling}) {
			t.Errorf("unexpected single edit: %+v", got.rule.Patterns)
		}
	}
}

func TestGroupEditKeepsUncheckedPatternAsAPreview(t *testing.T) {
	l, p := editFixture()
	preview := exactly(p, "*")
	form := &ruleForm{rule: &store.ToolRule{Patterns: []store.ToolPattern{p}}, shown: []store.ToolPattern{preview}}
	f := url.Values{editingField: {l.editID(exactly(p, ""))}, replacementField: {nextRepo}}
	got := l.editEntry(form, f)
	preview.Conditions = nextRepo
	if !slices.Equal(got.shown, []store.ToolPattern{preview}) ||
		len(got.rule.Patterns) != 1 || got.rule.Patterns[0].Pattern != p.Pattern {
		t.Error("lost the preview or checked the wildcard")
	}
	form.warning = "The list of tools changed."
	got = l.editEntry(form, f)
	if got.invalid == nil || got.editing == nil || got.editing.Text != nextRepo || got.rule.Patterns[0] != p {
		t.Error("a stale selection must retain the draft without applying it")
	}
}
