package toolselect

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const (
	ownerRepo = `(owner="tamcore", repo="mcp-auth-proxy")`
	anyRepo   = `(repo~="*")`
	notText   = "is not a text field"
	neverHas  = "never has this value"
)

func parse(t *testing.T, text string) Conditions {
	t.Helper()
	c, err := ParseConditions(text)
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return c
}

func TestConditionsHaveOneCanonicalForm(t *testing.T) {
	for text, want := range map[string]string{
		ownerRepo: ownerRepo,
		"(\trepo = \"mcp-auth-proxy\" ,\n owner=\"tamcore\" )": ownerRepo,
		`(repo~="mcp-*")`:                 `(repo~="mcp-*")`,
		`(a="x, y) \"z\" \\ \u00e9 <&>")`: `(a="x, y) \"z\" \\ é <&>")`,
		`(a="")`:                          `(a="")`,
		"(a=\"x  y\u00a0z\u200b\u202e\U000e0001\")": `(a="x  y\u00a0z\u200b\u202e\udb40\udc01")`,
		`(a="\n\t\u2028")`:                          `(a="\u000a\u0009\u2028")`,
		`(a=" spaces stay ", b.c-d$="1")`:           `(a=" spaces stay ", b.c-d$="1")`,
	} {
		got := parse(t, text)
		if got.String() != want {
			t.Errorf("%s is %s, want %s", text, got, want)
		}
		if again := parse(t, got.String()); again.String() != want {
			t.Errorf("the canonical form of %s is %s", want, again)
		}
	}
	sel, err := Parse(`github_* (repo="b", owner="a")`, []string{github})
	if err != nil || sel.String() != `github__*(owner="a", repo="b")` {
		t.Errorf("%s, %v", sel, err)
	}
	if got := parse(t, ownerRepo).Fields(); got != "owner, repo" {
		t.Errorf("fields %q", got)
	}
}

func TestBrokenConditionsAreNeverUsed(t *testing.T) {
	many := strings.Repeat(`a="x",`, maxConditions)
	for _, text := range []string{
		"", "()", "( )", `owner="x"`, `(owner)`, `(owner=)`, `(owner=x)`, `(owner='x')`, `(owner=="x")`, `(owner!="x")`,
		`(owner=~"x")`, `(owner~"x")`, `(owner="x"`, `(owner="x)`, `(owner="x\")`, `(owner="x\q")`, `(owner="\ud800")`,
		`(owner="x",)`, `(,owner="x")`, `(owner="x" repo="y")`, `(owner="x"; repo="y")`, `(owner="x") ` + "x",
		`(owner="x")(repo="y")`, `(owner="x", owner="y")`, `(owner="x", Owner="y")`, `(own er="x")`, `("owner"="x")`,
		"(owner=\"a\nb\")", "(owner=\"\xff\")", "(" + many + `b="x")`,
		`(a="` + strings.Repeat("\u00a0", maxExpression/4) + `")`, `(a="` + strings.Repeat("x", maxExpression) + `")`,
	} {
		if c, err := ParseConditions(text); err == nil {
			t.Errorf("%q gives %s", text, c)
		}
		if text == "" {
			continue
		}
		if sel, err := Parse("github__*"+text, []string{github}); strings.HasPrefix(text, "(") && err == nil {
			t.Errorf("github__*%q gives %s", text, sel)
		} else if err != nil && sel.Tool != "" {
			t.Errorf("a refused text leaves the selector %s", sel)
		}
	}
}

func object(t *testing.T, text string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

type callCases struct {
	Schema any
	Calls  []struct {
		Conditions, Arguments string
		Match                 bool
	}
}

func sharedCases(t *testing.T) callCases {
	t.Helper()
	raw, err := os.ReadFile("testdata/calls.json")
	if err != nil {
		t.Fatal(err)
	}
	var out callCases
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestConditionsHoldForTheSubmittedArguments(t *testing.T) {
	cases := sharedCases(t)
	schema := ReadSchema(cases.Schema)
	for _, tc := range cases.Calls {
		got, why := parse(t, tc.Conditions).Hold(json.RawMessage(tc.Arguments), schema)
		if got != tc.Match || got == (why != "") {
			t.Errorf("%s, %s: %v, %q", tc.Conditions, tc.Arguments, got, why)
		}
	}
	long := json.RawMessage(`{"repo":"` + strings.Repeat("x", maxValue+1) + `"}`)
	if ok, _ := parse(t, anyRepo).Hold(long, schema); ok {
		t.Error("a pattern is compared with a value of any length")
	}
	if ok, _ := (Conditions)(nil).Hold(json.RawMessage(`{}`), schema); ok {
		t.Error("no conditions hold for a call")
	}
}

// A call can have every field, but only the tool says which ones exist.
func TestConditionsNeedATextFieldOfTheTool(t *testing.T) {
	schema := ReadSchema(sharedCases(t).Schema)
	for text, problem := range map[string]string{
		`(owner="x")`: "", `(ref="x")`: "", `(branch="x")`: "", `(method~="*diff")`: "",
		`(missing="x")`: "no field missing", `(number="1")`: notText, `(labels="x")`: notText,
		`(any="x")`: notText, `(other="x")`: notText, `(mixed="x")`: notText,
		`(two="x")`: notText, `(method="delete")`: neverHas, `(kind="pull")`: neverHas,
		`(owner="x", number="1")`: notText,
		`(caseType="x")`:          notText, `(badEnum="read")`: notText, `(caseEnum="write")`: "", `(narrow~="*")`: "",
		`(narrow="write")`: neverHas, `(never~="*")`: neverHas,
	} {
		_, got := parse(t, text).Fits(schema)
		if (got == "") != (problem == "") || !strings.Contains(got, problem) {
			t.Errorf("%s: %q, want %q", text, got, problem)
		}
	}
	if optional, _ := parse(t, `(owner="x", ref="y")`).Fits(schema); len(optional) != 1 || optional[0] != "ref" {
		t.Errorf("optional fields %q", optional)
	}
	all, required := schema.TextFields()
	if strings.Join(all, " ") != "branch caseEnum kind method narrow never owner ref repo" ||
		strings.Join(required, " ") != "owner repo" {
		t.Errorf("text fields %q, required %q", all, required)
	}
	args := json.RawMessage(`{"owner":"x"}`)
	for name, unknown := range map[string]any{"none": nil, "empty": map[string]any{}, "raw": json.RawMessage(`{"type":`),
		"text": "x", "other spelling": object(t, `{"Properties":{"owner":{"type":"string"}}}`),
		"changed type": object(t, `{"properties":{"owner":{"type":"integer"}}}`)} {
		if ok, _ := parse(t, `(owner="x")`).Hold(args, ReadSchema(unknown)); ok {
			t.Errorf("a condition holds with the schema %s", name)
		}
	}
}

func FuzzParseConditions(f *testing.F) {
	f.Add(ownerRepo)
	f.Add(`(a~="*\"x\\", b="")`)
	f.Fuzz(func(t *testing.T, text string) {
		c, err := ParseConditions(text)
		if err != nil {
			return
		}
		again, err := ParseConditions(c.String())
		if err != nil || again.String() != c.String() {
			t.Errorf("%q is %s, and that is %s, %v", text, c, again, err)
		}
		if len(c) == 0 {
			t.Errorf("%q has no conditions", text)
		}
	})
}

// FuzzArguments compares with the decoder that servers use: if a condition for
// exactly one text holds, the decoded argument has this text.
func FuzzArguments(f *testing.F) {
	f.Add(`{"owner":"a"}`)
	f.Add(`{"owner":"a","\u006fwner":"b"}`)
	f.Add(`{"owner":"a","OWNER":"b"}`)
	f.Fuzz(func(t *testing.T, args string) {
		schema := ReadSchema(map[string]any{"properties": map[string]any{"owner": map[string]any{"type": "string"}}})
		ok, _ := Conditions{{Field: "owner", Text: "a"}}.Hold(json.RawMessage(args), schema)
		if !ok {
			return
		}
		var fold struct{ Owner string }
		var exact map[string]any
		if err := json.Unmarshal([]byte(args), &fold); err != nil || fold.Owner != "a" {
			t.Errorf("%q holds, but a server reads %q, %v", args, fold.Owner, err)
		}
		if err := json.Unmarshal([]byte(args), &exact); err != nil || exact["owner"] != "a" {
			t.Errorf("%q holds, but a server reads %v, %v", args, exact["owner"], err)
		}
	})
}
