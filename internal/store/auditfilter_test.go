package store

import (
	"slices"
	"testing"
	"time"
)

func TestAuditOptionsAndFilters(t *testing.T) {
	st := openTest(t)
	now := nowUTC()
	auditUsers(t, st, now)
	response := "Returned 100%_ready"
	add := func(id, owner, key, tool, result, text string, reply *string, offset time.Duration) {
		t.Helper()
		err := st.AppendAudit(t.Context(), &AuditEntry{ID: id, UserID: owner, KeyID: key, KeyLabel: "Same",
			ToolName: tool, Arguments: text, Response: reply, Outcome: result, CreatedAt: now.Add(offset)})
		if err != nil {
			t.Fatal(err)
		}
	}
	add("a", auditOwner, "k1", "git__list_issues", AuditSuccess, "100%_Ready", nil, 0)
	add("b", auditOwner, "k1", "git__list_issues", AuditToolError, "other", &response, 0)
	add("c", auditOwner, "k2", "github__list_issues", AuditFailed, "100Xready", nil, 0)
	add("d", auditOwner, "k2", "git__listXissues", "", "unrelated", nil, 0)
	add("e", auditOther, "private", "other__list_items", AuditSuccess, "100%_ready", nil, 0)
	add("f", auditOwner, "expired", "old__list_tags", AuditSuccess, "100%_ready", nil, -time.Second)
	opts, err := st.AuditOptionsForUser(t.Context(), auditOwner, now)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"git__listXissues", "git__list_issues", "github__list_issues"}
	if !slices.Equal(opts.Servers, []string{"git", "github"}) || !slices.Equal(opts.Tools, names) ||
		len(opts.Keys) != 2 || opts.Keys[0].ID != "k1" || opts.Keys[1].ID != "k2" {
		t.Fatalf("choices: %+v", opts)
	}
	check := func(q AuditQuery, ids ...string) {
		t.Helper()
		q.Since = now
		if got := auditIDs(t, st, auditOwner, q); !slices.Equal(got, ids) {
			t.Errorf("%+v: got %v, want %v", q, got, ids)
		}
	}
	if got := auditIDs(t, st, auditOther, AuditQuery{Search: "100%_ready"}); !slices.Equal(got, []string{"e"}) {
		t.Errorf("other user's matches: %v", got)
	}
	check(AuditQuery{KeyID: "k1"}, "b", "a")
	check(AuditQuery{Outcome: AuditNotRecorded}, "d")
	check(AuditQuery{Search: "100%_READY"}, "b", "a")
	check(AuditQuery{Tools: opts.MatchingTools("git", "list_*")}, "b", "a")
	check(AuditQuery{Tools: opts.MatchingTools("", "*__list_issues")}, "c", "b", "a")
	check(AuditQuery{Tools: opts.MatchingTools("github", "git__list_issues")})
	check(AuditQuery{Tools: opts.MatchingTools("git", ""), Search: "returned", Outcome: AuditToolError, Limit: 1}, "b")
}

func TestAuditToolPatterns(t *testing.T) {
	const readTool, plainTool = "a__read", "plain"
	opts := AuditOptions{Tools: []string{plainTool, readTool, "a__repo__read", "a__read_more", "b__read", "b__a__read"}}
	for pattern, want := range map[string][]string{
		"read":       {readTool, "b__read"},
		readTool:     {readTool},
		"a__*__read": {"a__repo__read"},
		"*read*":     opts.Tools[1:],
		plainTool:    {plainTool},
		"read%":      {},
		"read?":      {},
		"READ":       {},
	} {
		got := opts.MatchingTools("", pattern)
		if got == nil || !slices.Equal(got, want) {
			t.Errorf("%q: got %#v, want %v", pattern, got, want)
		}
	}
}
