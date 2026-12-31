package ui

import (
	"strings"
	"testing"
)

func TestWhitelistOverviewKeepsEveryEntry(t *testing.T) {
	r := Rule{ID: "r1", Name: "Daily review", Stale: true,
		Tools: []RuleTool{{Name: "forge__issues"}, {Name: "forge__pulls"}},
		Conditions: []RuleConditions{{
			Tools:      []RuleTool{{Name: "notes__list"}, {Name: "notes__find"}},
			Patterns:   []RulePattern{{Name: "notes__read_*"}},
			Conditions: "team=docs", Missing: true, Problem: "damaged, allows nothing",
		}}}
	_, html := render(t, New(nil), "whitelist", Page{Data: WhitelistData{Rules: []Rule{r}}})
	for _, want := range []string{
		"4 tools", "1 pattern", "1 condition group", "and future tools", "damaged, allows nothing",
		"forge__issues", "forge__pulls", "notes__find", "notes__list", "notes__read_*", "team=docs",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
	_, after, found := strings.Cut(html, "</details>")
	if !found || !strings.Contains(after, "Unavailable: the server") {
		t.Error("the stale server warning must stay visible outside the disclosure")
	}
}
