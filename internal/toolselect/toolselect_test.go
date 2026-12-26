package toolselect

import (
	"regexp"
	"strings"
	"testing"
)

const (
	github, myKB     = "github", "my_kb"
	lists, issueRead = "list_*", "issue_read"
	exactServer      = "exact name of one of your servers"
)

func TestMatchCoversTheWholeName(t *testing.T) {
	for _, tc := range []struct {
		pattern, name string
		want          bool
	}{
		{lists, "list_issues", true},
		{lists, "list_", true},
		{lists, "issue_list_x", false},
		{lists, "LIST_issues", false},
		{"*_read", issueRead, true},
		{"*_read", "issue_read_all", false},
		{"*", "", true},
		{"*", "anything__at_all", true},
		{"**a***b", "xaxb", true},
		{"a*a", "a", false},
		{"a*a", "aa", true},
		{"a.c", "abc", false},
		{"a.*", "a.b", true},
		{"[a-z]?", "b", false},
		{"%_", "ab", false},
		{issueRead, issueRead, true},
		{issueRead, "issue_rea", false},
		{"é*", "éa", true},
	} {
		if got := Match(tc.pattern, tc.name); got != tc.want {
			t.Errorf("%q, %q: %v", tc.pattern, tc.name, got)
		}
	}
}

func TestParseNamesOneServer(t *testing.T) {
	servers := []string{"kb", github, myKB, "a", "a__b", "under_", "My Server"}
	for text, want := range map[string][2]string{
		"kb__*":                     {"kb", "*"},
		" github_* ":                {github, "*"},
		"github__list_*":            {github, lists},
		"github__get_file_contents": {github, "get_file_contents"},
		"github__ns__*__x":          {github, "ns__*__x"},
		"my_kb__bm_*":               {myKB, "bm_*"},
		"My Server__a*":             {"My Server", "a*"},
		"my_kb_*":                   {myKB, "*"},
		"a__c__*":                   {"a", "c__*"},
		"under__*":                  {"under_", "*"},
		"github__a.b/*":             {github, "a.b/*"},
	} {
		if got, err := Parse(text, servers); err != nil || got.Server != want[0] || got.Tool != want[1] {
			t.Errorf("%q: %+v, %v", text, got, err)
		}
	}
	for text, reason := range map[string]string{
		"":                                       "enter a pattern such as server__list_*",
		"*":                                      exactServer,
		"*__*":                                   exactServer,
		"git*__list":                             exactServer,
		"other__*":                               exactServer,
		"github":                                 exactServer,
		"github__":                               exactServer,
		"github_list_*":                          exactServer,
		"GitHub__*":                              "github__",
		"a__b__*":                                "can mean b__* of a or * of a__b",
		"a__b_*":                                 "can mean b_* of a or * of a__b",
		`github__*(owner="tamcore"`:              "close the parenthesis",
		`github__*(owner)`:                       "use = for exactly this text",
		"github__*(":                             "has the form",
		"github__list_* github__x":               "no spaces",
		"github__a\x00*":                         "no spaces",
		"github__" + strings.Repeat("a", MaxLen): "at most 256",
	} {
		if got, err := Parse(text, servers); err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("%q: %+v, %v, want %q", text, got, err, reason)
		}
	}
}

func TestServerCaseHintDoesNotSelectAServer(t *testing.T) {
	const mixed = "Github"
	const conditions = `(owner="tamcore", repo="packtrace")`
	for _, tc := range []struct {
		text    string
		servers []string
		want    string
	}{
		{"github__*" + conditions, []string{mixed}, "Github__"},
		{"GITHUB_* " + conditions, []string{mixed}, "Github__"},
		{"my_kb__list_*", []string{"My_KB"}, "My_KB__"},
		{"github__*", []string{mixed, "GitHub"}, exactServer},
		{"a__b__*", []string{"A", "A__B"}, exactServer},
		{"a__*", []string{"A", "A_"}, exactServer},
		{"github__" + conditions, []string{mixed}, exactServer},
	} {
		got, err := Parse(tc.text, tc.servers)
		if err == nil || got.Server != "" || !strings.Contains(err.Error(), tc.want) ||
			strings.Contains(err.Error(), "packtrace") {
			t.Errorf("%q with %v: %+v, %v, want an error with %q", tc.text, tc.servers, got, err, tc.want)
		}
	}
	text := "Github__*" + conditions
	if got, err := Parse(text, []string{"GitHub", mixed}); err != nil || got.String() != text {
		t.Errorf("exact spelling: %+v, %v", got, err)
	}
}

func FuzzMatch(f *testing.F) {
	f.Add(lists, "list_issues")
	f.Add("*a*b**", "xaab")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, pattern, name string) {
		if len(pattern) > MaxLen || len(name) > MaxLen {
			return
		}
		parts := strings.Split(pattern, Any)
		for i, part := range parts {
			parts[i] = regexp.QuoteMeta(part)
		}
		want, err := regexp.Compile(`(?s)\A` + strings.Join(parts, `.*`) + `\z`)
		if err != nil {
			return // not UTF-8
		}
		if got := Match(pattern, name); got != want.MatchString(name) && strings.ToValidUTF8(name, "") == name {
			t.Errorf("%q, %q: %v", pattern, name, got)
		}
	})
}

func FuzzParse(f *testing.F) {
	f.Add("github__list_*")
	f.Add("kb_*")
	f.Add(`github__*(owner="x")`)
	f.Fuzz(func(t *testing.T, text string) {
		servers := []string{github, "kb", "kb_x"}
		got, err := Parse(text, servers)
		if err != nil {
			return
		}
		again, err := Parse(got.String(), servers)
		if err != nil || again.String() != got.String() {
			t.Errorf("%q is %+v, and its canonical form is %+v, %v", text, got, again, err)
		}
		if strings.ContainsAny(got.Tool, "() ") || strings.Contains(got.Server, Any) {
			t.Errorf("%q gives %+v", text, got)
		}
	})
}
