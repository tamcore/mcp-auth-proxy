package webui

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

const (
	newScheduleID   = "new"
	schedulePath    = whitelistPath + "/schedule"
	scheduleField   = "schedule"
	changedSchedule = "The schedule or its linked rules changed. Reload the whitelist and review them again."
)

func (l *whitelist) scheduleValue(s *store.Schedule) string {
	if s == nil {
		return ""
	}
	return l.sign(fmt.Sprintf("rule-schedule\x00%q %q %d", s.UserID, s.ID, s.Revision))[:32]
}

func (l *whitelist) scheduleRows() []view.ScheduleRow {
	rows := make([]view.ScheduleRow, 0, len(l.schedules))
	now := time.Now()
	for _, s := range l.schedules {
		row := view.ScheduleRow{Schedule: s, Value: l.scheduleValue(s), Summary: view.ScheduleSummary(s),
			Active: s.Active(now)}
		for _, r := range l.rules {
			if r.Schedule != nil && r.Schedule.ID == s.ID {
				row.Links = append(row.Links, view.RuleLink{ID: r.ID, Name: ruleName(r)})
			}
		}
		rows = append(rows, row)
	}
	return rows
}

func (l *whitelist) scheduleEditor(id string) *view.ScheduleEditor {
	if id == newScheduleID {
		return &view.ScheduleEditor{ScheduleRow: view.ScheduleRow{Schedule: &store.Schedule{
			Minutes: 15, Repeat: "once", Zone: "UTC", ReadOnly: true}}}
	}
	for _, row := range l.scheduleRows() {
		if row.ID == id {
			return &view.ScheduleEditor{ScheduleRow: row}
		}
	}
	return nil
}

// A stale choice must stop even a preview: rendering it as "Any time" could
// broaden access on the next save.
func (l *whitelist) scheduleChoice(f url.Values, saved *store.ToolRule) (*store.Schedule, bool) {
	var previous *store.Schedule
	if saved != nil {
		previous = saved.Schedule
	}
	if f.Get("previous_schedule") != l.scheduleValue(previous) {
		return nil, false
	}
	if len(f[scheduleField]) != 1 {
		return nil, len(f[scheduleField]) == 0 && previous == nil && len(l.schedules) == 0
	}
	choice := f.Get(scheduleField)
	if choice == "" {
		return nil, true
	}
	return l.scheduleByVersion(choice)
}

func (l *whitelist) scheduleByVersion(version string) (*store.Schedule, bool) {
	for _, s := range l.schedules {
		if version == l.scheduleValue(s) {
			return s, true
		}
	}
	return nil, false
}

func (ui *WebUI) handleSaveSchedule(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "unreadable form", http.StatusBadRequest)
		return
	}
	list, ok := ui.whitelistFor(w, r, user)
	if !ok {
		return
	}
	f := r.PostForm
	editor := list.scheduleEditor(f.Get("id"))
	if editor == nil || editor.Value != f.Get("version") {
		http.Error(w, changedSchedule, http.StatusConflict)
		return
	}
	s := *editor.Schedule
	s.UserID, s.Name = user.ID, strings.TrimSpace(f.Get(nameField))
	s.Start, s.Zone, s.Repeat = f.Get("start"), strings.TrimSpace(f.Get("zone")), f.Get("repeat")
	s.Minutes, _ = strconv.Atoi(f.Get("minutes"))
	s.ReadOnly = f.Has("read_only")
	if err := s.Validate(); err != nil {
		editor.Schedule, editor.Error = &s, upperFirst(err.Error())+"."
		list.scheduleForm = editor
		ui.renderWhitelist(w, user, list, nil)
		return
	}
	if s.ID == "" {
		s.ID = "s_" + strings.ToLower(rand.Text()[:16])
	}
	if err := ui.store.SaveSchedule(r.Context(), &s); err != nil {
		ui.scheduleError(w, err)
		return
	}
	ui.logger.Info("whitelist schedule saved", "schedule", s.ID, "user", user.Username, "read_only", s.ReadOnly)
	http.Redirect(w, r, whitelistPath+"#"+s.ID, http.StatusSeeOther)
}

func (ui *WebUI) handleDeleteSchedule(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	list, ok := ui.whitelistFor(w, r, user)
	if !ok {
		return
	}
	s, ok := list.scheduleByVersion(r.PostFormValue("version"))
	if !ok {
		http.Error(w, changedSchedule, http.StatusConflict)
		return
	}
	if err := ui.store.DeleteSchedule(r.Context(), user.ID, s.ID, s.Revision); err != nil {
		ui.scheduleError(w, err)
		return
	}
	ui.logger.Info("whitelist schedule removed", "schedule", s.ID, "user", user.Username)
	http.Redirect(w, r, whitelistPath, http.StatusSeeOther)
}

func (ui *WebUI) scheduleError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrChanged):
		http.Error(w, changedSchedule, http.StatusConflict)
	case errors.Is(err, store.ErrNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	default:
		ui.logger.Error("change whitelist schedule", "error", err)
		http.Error(w, "could not change the schedule", http.StatusInternalServerError)
	}
}

// The choices and the rules are separate reads. Reject a mixed snapshot
// rather than showing "Any time" for an absent choice.
func (l *whitelist) schedulesCurrent() bool {
	versions := make(map[string]int64, len(l.schedules))
	for _, s := range l.schedules {
		versions[s.ID] = s.Revision
	}
	for _, r := range l.rules {
		if s := r.Schedule; s != nil && (s.Revision == 0 || versions[s.ID] != s.Revision) {
			return false
		}
	}
	return true
}
