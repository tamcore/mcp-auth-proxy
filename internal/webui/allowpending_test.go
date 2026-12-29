package webui

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const lampFull = lamp + store.NamespaceSep + lampTool

func TestPortalQualifiesReadOnlyWindows(t *testing.T) {
	e := newRuleUI(t)
	window := lunchForm()
	window.Set("zone", "UTC")
	window.Set("start", time.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04"))
	if code, _ := postForm(t, e.ts, e.alice, scheduleURL, window); code != http.StatusSeeOther {
		t.Fatal(code)
	}
	form := e.form(scopeSelected, aliceKey)
	form.Set(scheduleKey, e.lunchValue())
	if code, _ := e.save(form); code != http.StatusSeeOther {
		t.Fatal(code)
	}
	const hint = "the server marks the tool read-only"
	const exception = "except for tools on the"
	body := portalBody(t, e.ts, e.alice)
	if strings.Count(body, hint) != 1 || strings.Contains(body, exception) {
		t.Error("a read-only window alone must not promise a code-free call")
	}
	// A separate ordinary grant still applies to the same key.
	form.Set(scheduleKey, "")
	if code, _ := e.save(form); code != http.StatusSeeOther {
		t.Fatal(code)
	}
	if body = portalBody(t, e.ts, e.alice); strings.Count(body, exception) != 1 || strings.Contains(body, hint) {
		t.Error("an independent rule must not inherit the read-only restriction")
	}
}

// block opens a request of alice's first key for a tool of lamp.
func (e *ruleUI) block(tool string) *store.Challenge {
	e.t.Helper()
	key, err := e.st.KeyByID(e.t.Context(), aliceKey)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.g.Block(e.t.Context(), key, e.target(tool)); err != nil {
		e.t.Fatal(err)
	}
	ch, err := e.st.PendingChallengeAny(e.t.Context(), aliceKey)
	if err != nil {
		e.t.Fatal(err)
	}
	return ch
}

func allowPath(id string) string { return "/portal/pending/" + id + "/allow" }

func (e *ruleUI) wantStatus(id, want string) {
	e.t.Helper()
	ch, err := e.st.ChallengeByID(e.t.Context(), id)
	if err != nil || ch.Status != want {
		e.t.Errorf("request: %+v, %v, want %s", ch, err, want)
	}
}

func TestAlwaysAllowSavesOneRuleAndEndsTheRequest(t *testing.T) {
	e := newRuleUI(t)
	ch := e.block(lampTool)
	code, _ := e.g.PendingCode(ch.ID)
	body := portalBody(t, e.ts, e.alice)
	for _, text := range []string{allowPath(ch.ID), "#" + e.ref(aliceKey) + " · static", "Approve lamp only · 8h",
		"No session starts."} {
		if !strings.Contains(body, text) {
			t.Errorf("the card does not have %q", text)
		}
	}
	// What the form sends is ignored: the stored request decides.
	forged := url.Values{clientField: {aliceTablet}, scopeField: {scopeAll},
		toolField: {e.ui.toolValue(e.target("other"))}}
	status, body := postForm(t, e.ts, e.alice, allowPath(ch.ID), forged)
	rules := e.rules(testAlice)
	if status != http.StatusOK || !isNarrow(rules, e.target(lampTool)) {
		t.Fatalf("%d, rules %+v", status, rules)
	}
	for _, text := range []string{`href="` + whitelistPath + "#" + rules[0].ID, "No session started.", lampFull} {
		if !strings.Contains(body, text) {
			t.Errorf("the result does not have %q", text)
		}
	}
	e.wantEnded(ch.ID, code)
	if status, _ := postForm(t, e.ts, e.alice, allowPath(ch.ID), nil); status != http.StatusGone {
		t.Errorf("second submission: %d", status)
	}
	if n := len(e.rules(testAlice)); n != 1 {
		t.Errorf("%d rules after a second submission", n)
	}
	if body := portalBody(t, e.ts, e.alice); strings.Count(body, "except for tools on the") != 1 {
		t.Error("the portal does not mark the one key with a rule")
	}
}

// wantEnded checks that neither the code nor the link of a request opens a session.
func (e *ruleUI) wantEnded(id, code string) {
	t := e.t
	t.Helper()
	key, err := e.st.KeyByID(t.Context(), aliceKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.Verify(t.Context(), key, code); !errors.Is(err, gate.ErrNoChallenge) {
		t.Errorf("the old code: %v", err)
	}
	link, err := url.Parse(e.g.ApproveURL(id))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.Approve(t.Context(), id, link.Query().Get("sig")); !errors.Is(err, gate.ErrApproved) {
		t.Errorf("the old link: %v", err)
	}
	if _, err := e.st.SessionFor(t.Context(), aliceKey, store.Scope{}, time.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a session exists: %v", err)
	}
}

func (e *ruleUI) ref(id string) string {
	e.t.Helper()
	k, err := e.st.KeyByID(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return k.Ref()
}

func TestAlwaysAllowCoversOnlyTheShownTool(t *testing.T) {
	e := newRuleUI(t)
	first := e.block(lampTool)
	if second := e.block("turn_off"); second.ID != first.ID || second.ToolName != lampFull {
		t.Fatalf("the second blocked tool changed the request: %+v", second)
	}
	if status, _ := postForm(t, e.ts, e.alice, allowPath(first.ID), nil); status != http.StatusOK {
		t.Fatal(status)
	}
	if _, err := e.st.MatchToolRule(t.Context(), aliceKey, e.target("turn_off"), nil); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the second tool is allowed: %v", err)
	}
	if next := e.block("turn_off"); next.ID == first.ID || next.Status != store.ChallengePending {
		t.Errorf("the second tool gets no request of its own: %+v", next)
	}
}

// refusedAllow is a click on Always allow that must save no rule.
type refusedAllow struct {
	user   string
	before func(e *ruleUI, id string) error
	code   int
	status string
}

func (tc refusedAllow) run(t *testing.T) {
	e := newRuleUI(t)
	ch := e.block(lampTool)
	var cookie *http.Cookie
	if tc.user != "" {
		cookie = e.cookie(tc.user)
	}
	if tc.before != nil {
		if err := tc.before(e, ch.ID); err != nil {
			t.Fatal(err)
		}
	}
	if code, _ := postForm(t, e.ts, cookie, allowPath(ch.ID), nil); code != tc.code {
		t.Errorf("status %d, want %d", code, tc.code)
	}
	if n := len(e.rules(testAlice)) + len(e.rules(testBob)); n != 0 {
		t.Errorf("%d rules", n)
	}
	want := store.ChallengePending
	if tc.status != "" {
		want = tc.status
	}
	e.wantStatus(ch.ID, want)
	if body := portalBody(t, e.ts, e.alice); tc.code == http.StatusConflict && strings.Contains(body, allowPath(ch.ID)) {
		t.Error("the card still offers a rule")
	}
}

func TestAlwaysAllowRefusals(t *testing.T) {
	const failInsert = `CREATE TRIGGER full BEFORE INSERT ON tool_rules BEGIN SELECT RAISE(ABORT, 'full'); END`
	for name, tc := range map[string]refusedAllow{
		"another user": {user: testBob, code: http.StatusNotFound},
		"signed out":   {code: http.StatusFound},
		"replaced server": {user: testAlice, code: http.StatusConflict, before: func(e *ruleUI, _ string) error {
			return e.st.CreateUserUpstream(t.Context(), &store.UserUpstream{ID: ownLamp, UserID: "u_" + testAlice,
				Name: lamp, URL: e.lamp.URL, CreatedAt: time.Now()})
		}},
		"no known server": {user: testAlice, code: http.StatusConflict, before: func(e *ruleUI, id string) error {
			_, err := e.st.DB().ExecContext(t.Context(), `UPDATE challenges SET provider = '' WHERE id = ?`, id)
			return err
		}},
		"revoked key": {user: testAlice, code: http.StatusGone, status: store.ChallengeSuperseded,
			before: func(e *ruleUI, _ string) error { return e.st.RevokeKey(t.Context(), aliceKey, time.Now()) }},
		"expired": {user: testAlice, code: http.StatusGone, before: func(e *ruleUI, id string) error {
			_, err := e.st.DB().ExecContext(t.Context(), `UPDATE challenges SET expires_at = ? WHERE id = ?`,
				store.FormatTime(time.Now().Add(-time.Minute)), id)
			return err
		}},
		"failed write": {user: testAlice, code: http.StatusInternalServerError, before: func(e *ruleUI, _ string) error {
			_, err := e.st.DB().ExecContext(t.Context(), failInsert)
			return err
		}},
	} {
		t.Run(name, tc.run)
	}
}
