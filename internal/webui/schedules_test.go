package webui

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	scheduleURL = "/portal/whitelist/schedule"
	scheduleKey = "schedule"
	testNoon    = "2026-01-01T12:00"
	lunchName   = "Lunch digest"
)

func lunchForm() url.Values {
	return url.Values{"id": {newScheduleID}, "name": {lunchName}, "start": {testNoon}, "zone": {"Europe/Berlin"},
		"repeat":  {"daily"},
		"minutes": {"15"}, "read_only": {"yes"}}
}

func (e *ruleUI) addLunch() string {
	e.t.Helper()
	if status, _ := postForm(e.t, e.ts, e.alice, scheduleURL, lunchForm()); status != http.StatusSeeOther {
		e.t.Fatal(status)
	}
	return e.lunchValue()
}

func (e *ruleUI) lunchValue() string {
	e.t.Helper()
	m := regexp.MustCompile(`<option value="([^"]+)"[^>]*>Lunch digest`).FindStringSubmatch(e.page("?add=1"))
	if len(m) == 0 {
		e.t.Fatal("no schedule choice")
	}
	return m[1]
}

func TestWhitelistScheduleLinkAndStaleForms(t *testing.T) {
	e := newRuleUI(t)
	choice := e.addLunch()
	f := e.form(scopeSelected, aliceKey)
	f.Set(scheduleKey, choice)
	f.Set(newPatternField, "lamp__turn_*")
	if code, body := e.save(f); code != 200 || !strings.Contains(body, "selected>Lunch digest") {
		t.Fatal("preview lost schedule", code)
	}
	f.Del(newPatternField)
	if code, _ := e.save(f); code != 303 {
		t.Fatal(code)
	}
	rule := e.rules(testAlice)[0]
	if rule.Schedule == nil || !rule.Schedule.ReadOnly || rule.Schedule.Start != testNoon {
		t.Fatal(rule)
	}
	if !strings.Contains(e.page("?edit="+rule.ID), `data-schedule-note></p>`) {
		t.Fatal("only a script can keep the separate schedule note in sync with the selection")
	}
	remove := url.Values{"version": {e.lunchValue()}}
	if code, _ := postForm(t, e.ts, e.alice, scheduleURL+"/delete", remove); code != 409 {
		t.Fatal(code)
	}
	f.Set("id", e.editValue(rule.ID))
	f.Set(scheduleKey, "")
	if code, _ := e.save(f); code != 409 {
		t.Fatal("stale edit", code)
	}
	f.Set("previous_schedule", e.lunchValue())
	f.Set(newPatternField, "lamp__turn_*")
	code, preview := e.save(f)
	if code != http.StatusOK || fields(preview).Get("id") != f.Get("id") {
		t.Fatal("preview of detachment lost the reviewed rule version", code)
	}
	f = fields(preview)
	f.Set(scheduleKey, "")
	if code, _ := e.save(f); code != 303 {
		t.Fatal(code)
	}
	if e.rules(testAlice)[0].Schedule != nil {
		t.Fatal("failed to detach")
	}
	remove.Set("version", e.lunchValue())
	if code, _ := postForm(t, e.ts, e.alice, scheduleURL+"/delete", remove); code != 303 {
		t.Fatal(code)
	}
}

func TestScheduleDeleteRejectsOldConfirmation(t *testing.T) {
	e := newRuleUI(t)
	version := e.addLunch()
	if !strings.Contains(e.page(""), `name="version" value="`+version+`"`) {
		t.Fatal("remove confirmation missing schedule version")
	}
	schedules, err := e.st.ListSchedules(t.Context(), "u_"+testAlice)
	if err != nil || len(schedules) != 1 {
		t.Fatal(schedules, err)
	}
	schedules[0].Name = "Dinner"
	if err := e.st.SaveSchedule(t.Context(), schedules[0]); err != nil {
		t.Fatal(err)
	}
	remove := url.Values{"version": {version}}
	if code, _ := postForm(t, e.ts, e.alice, scheduleURL+"/delete", remove); code != http.StatusConflict {
		t.Fatalf("stale confirmation: %d", code)
	}
	if !strings.Contains(e.page(""), "Dinner") {
		t.Fatal("changed schedule was removed")
	}
}

func TestScheduleEditRejectsMovedServer(t *testing.T) {
	e := newRuleUI(t)
	e.addLunch()
	ctx := t.Context()
	old := store.UserUpstream{ID: ownLamp, UserID: "u_" + testAlice, Name: "kitchen", URL: e.lamp.URL}
	if err := e.st.CreateUserUpstream(ctx, &old); err != nil {
		t.Fatal(err)
	}
	schedules, err := e.st.ListSchedules(ctx, old.UserID)
	if err != nil || len(schedules) != 1 {
		t.Fatal(schedules, err)
	}
	cfg := old.Config()
	rule := &store.ToolRule{ID: "r_kitchen", UserID: old.UserID, AllKeys: true, Schedule: schedules[0],
		Tools: []store.ToolTarget{{Provider: cfg.Provider(), Server: old.Name, Tool: lampTool}}}
	if err := e.st.SaveToolRule(ctx, rule, true); err != nil {
		t.Fatal(err)
	}
	edit := lunchForm()
	edit.Set("id", rule.Schedule.ID)
	edit.Set("version", e.lunchValue())
	edit.Set("minutes", "45")
	next := old
	next.ID, next.URL = "us_moved", toolsUpstream(t)
	if err := e.st.ReplaceUserUpstreamURL(ctx, old.ID, &next); err != nil {
		t.Fatal(err)
	}
	if code, _ := postForm(t, e.ts, e.alice, scheduleURL, edit); code != http.StatusConflict {
		t.Fatalf("edit after provider change: %d", code)
	}
	if got := e.rules(testAlice)[0].Schedule; got.Minutes != 15 {
		t.Fatal(got)
	}
}

func TestScheduleOwnershipAndValidation(t *testing.T) {
	e := newRuleUI(t)
	choice := e.addLunch()
	bob := e.cookie(testBob)
	f := e.form(scopeAll)
	f.Set(scheduleKey, choice)
	if code, _ := postForm(t, e.ts, bob, whitelistPath, f); code != 409 {
		t.Fatal(code)
	}
	if body := getBody(t, e.ts, bob, whitelistPath); strings.Contains(body, lunchName) {
		t.Fatal("foreign schedule visible")
	}
	for field, value := range map[string]string{
		"minutes": "-5", "start": "invalid", "zone": "bad/zone", "repeat": "never",
	} {
		data := lunchForm()
		data.Set(field, value)
		if code, body := postForm(t, e.ts, e.alice, scheduleURL, data); code != 400 || !strings.Contains(body, lunchName) {
			t.Fatal(code)
		}
	}
}

func TestScheduleEditChecksReviewAndUpdatesLinkedRule(t *testing.T) {
	e := newRuleUI(t)
	choice := e.addLunch()
	f := e.form(scopeAll)
	f.Set(scheduleKey, choice)
	if code, _ := e.save(f); code != 303 {
		t.Fatal(code)
	}
	s := e.rules(testAlice)[0].Schedule
	edit := lunchForm()
	edit.Set("id", s.ID)
	edit.Set("version", choice)
	edit.Set("minutes", "45")
	if code, _ := postForm(t, e.ts, e.alice, scheduleURL, edit); code != 409 {
		t.Fatalf("missed new link: %d", code)
	}
	edit.Set("version", e.lunchValue())
	if code, _ := postForm(t, e.ts, e.cookie(testBob), scheduleURL, edit); code != 409 {
		t.Fatalf("foreign change: %d", code)
	}
	if code, _ := postForm(t, e.ts, e.alice, scheduleURL, edit); code != 303 {
		t.Fatal(code)
	}
	if got := e.rules(testAlice)[0].Schedule; got.Minutes != 45 || !got.ReadOnly {
		t.Fatal(got)
	}
	f.Set(scheduleKey, edit.Get("version"))
	if code, _ := e.save(f); code != 409 {
		t.Fatalf("stale schedule: %d", code)
	}
}

func TestSampleChecksScheduleAndReadOnlyHint(t *testing.T) {
	e := newRepoUI(t)
	form := e.previewed("github__pull_*" + ourRepo)
	window := lunchForm()
	window.Set("start", time.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04"))
	window.Set("zone", "UTC")
	if code, _ := postForm(t, e.ruleUI.ts, e.alice, scheduleURL, window); code != 303 {
		t.Fatal(code)
	}
	form.Set(scheduleKey, e.lunchValue())
	if got := e.try(form, pullRead, ourArgs); !strings.Contains(got, noCodeNeeded) {
		t.Error(got)
	}
	if got := e.try(form, reviewWrite, ourArgs); !strings.Contains(got, "does not mark this tool read-only") {
		t.Error(got)
	}
	schedules, err := e.st.ListSchedules(t.Context(), "u_"+testAlice)
	if err != nil || len(schedules) != 1 {
		t.Fatal(schedules, err)
	}
	schedules[0].Start = "2099-12-31T22:00"
	if err := e.st.SaveSchedule(t.Context(), schedules[0]); err != nil {
		t.Fatal(err)
	}
	form.Set(scheduleKey, e.lunchValue())
	if got := e.try(form, pullRead, ourArgs); !strings.Contains(got, "outside its window") {
		t.Error(got)
	}
}

// A rule read after its choices can see a newer version of the schedule.
// Showing the default "Any time" there would widen the grant on save.
func TestRuleEditorRejectsMixedScheduleVersions(t *testing.T) {
	e := newRuleUI(t)
	f := e.form(scopeAll)
	f.Set(scheduleKey, e.addLunch())
	if code, _ := e.save(f); code != 303 {
		t.Fatal(code)
	}
	rules := e.rules(testAlice)
	row := *rules[0].Schedule
	list := whitelist{rules: rules, schedules: []*store.Schedule{&row}}
	if !list.schedulesCurrent() {
		t.Fatal("consistent choices rejected")
	}
	row.Revision--
	if list.schedulesCurrent() {
		t.Fatal("older choices accepted")
	}
	list.schedules = nil
	if list.schedulesCurrent() {
		t.Fatal("missing choice accepted")
	}
}
