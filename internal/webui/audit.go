package webui

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

const (
	auditPath        = "/portal/audit"
	auditPageSize    = 100
	beforeParam      = "before"
	auditServerField = "server"
)

// auditSince is the retention cutoff that history and counts share. Older
// entries wait for the purge and are not shown.
func (ui *WebUI) auditSince(now time.Time) time.Time { return now.Add(-ui.cfg.Audit.Retention) }

// Keep search terms out of URLs, including when moving between pages.
func auditFilters(r *http.Request) (view.AuditFilters, bool) {
	if err := r.ParseForm(); err != nil {
		return view.AuditFilters{}, false
	}
	form := r.PostForm
	f := view.AuditFilters{Key: form.Get("key"), Server: form.Get(auditServerField), Result: form.Get("result"),
		Tool: strings.TrimSpace(form.Get(toolField)), Search: form.Get("q")}
	switch f.Result {
	case "", store.AuditSuccess, store.AuditToolError, store.AuditFailed, store.AuditNotRecorded:
		return f, utf8.RuneCountInString(f.Tool) <= 1024 && utf8.RuneCountInString(f.Search) <= 4096
	default:
		return f, false
	}
}

// Use opaque form values even for deleted keys. A legacy ID can contain part of the token.
func (ui *WebUI) auditKeys(keys []store.AuditKey, selected string) ([]view.AuditKeyChoice, string) {
	counts := make(map[string]int)
	for _, k := range keys {
		counts[k.Label]++
	}
	var id string
	choices := make([]view.AuditKeyChoice, 0, len(keys))
	for _, k := range keys {
		value := ui.sessions.sign("audit-key\x00" + k.ID)[:32]
		if value == selected {
			id = k.ID
		}
		label := k.Label
		if k.Ref == "" {
			label += " (deleted) #" + value[:8]
		} else if counts[label] > 1 {
			label += " #" + k.Ref
		}
		choices = append(choices, view.AuditKeyChoice{Value: value, Label: label})
	}
	return choices, id
}

func (ui *WebUI) handleAudit(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	f, ok := auditFilters(r)
	if !ok {
		http.Error(w, "invalid audit filters", http.StatusBadRequest)
		return
	}
	q := store.AuditQuery{Since: ui.auditSince(time.Now()), Limit: auditPageSize + 1, Search: f.Search, Outcome: f.Result}
	if before := r.URL.Query().Get(beforeParam); before != "" {
		cursor, err := store.ParseAuditCursor(before)
		if err != nil {
			http.Error(w, "invalid page address", http.StatusBadRequest)
			return
		}
		q.Before = &cursor
	}
	opts, err := ui.store.AuditOptionsForUser(r.Context(), user.ID, q.Since)
	if err != nil {
		ui.logger.Error("list audit options", "error", err)
		http.Error(w, "could not load audit log", http.StatusInternalServerError)
		return
	}
	keys, id := ui.auditKeys(opts.Keys, f.Key)
	data := view.AuditData{Retention: retentionLabel(ui.cfg.Audit.Retention), Responses: responsesLabel(ui.cfg.Audit),
		PageSize: auditPageSize, Paged: q.Before != nil, Filters: f,
		Keys: keys, Servers: opts.Servers, Tools: opts.ToolChoices()}
	q.KeyID, q.Tools = id, opts.MatchingTools(f.Server, f.Tool)
	// The last call for a selected key or server may have expired since the form was shown.
	if f.Key != "" && id == "" {
		data.Keys = append(keys, view.AuditKeyChoice{Value: f.Key, Label: "Unavailable key"})
		q.Tools = []string{}
	}
	if f.Server != "" && !slices.Contains(opts.Servers, f.Server) {
		data.Servers = append(data.Servers, f.Server)
	}
	data.Entries, err = ui.store.ListAuditForUser(r.Context(), user.ID, q)
	if err != nil {
		ui.logger.Error("list audit", "error", err)
		http.Error(w, "could not load audit log", http.StatusInternalServerError)
		return
	}
	if len(data.Entries) > auditPageSize {
		data.Entries = data.Entries[:auditPageSize]
		data.Older = auditPath + "?" + url.Values{beforeParam: {data.Entries[auditPageSize-1].Cursor().String()}}.Encode()
	}
	ui.pages.Render(w, http.StatusOK, "audit", page("audit log", user, data))
}
