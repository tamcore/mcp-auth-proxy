package webui

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// handleAllowPending is "Always allow": it saves a rule for exactly the key and
// the tool of an open request, and closes the request without a session. Key,
// server and tool come from the stored request, never from the form.
func (ui *WebUI) handleAllowPending(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	status, res, err := ui.allowPending(r.Context(), user, r.PathValue("id"))
	if err != nil {
		ui.logger.Error("always allow", "user", user.Username, "error", err)
		status, res = http.StatusInternalServerError, view.ResultData{Tone: view.ToneError, Heading: "Not saved",
			Message: "The proxy could not save the rule. Nothing was changed: go back to the portal and try again."}
	}
	res.Back = "/"
	ui.pages.Render(w, status, "result", view.Page{Title: res.Heading, Data: res})
}

func (ui *WebUI) allowPending(ctx context.Context, user *store.User, id string) (int, view.ResultData, error) {
	unknown := view.ResultData{Tone: view.ToneError, Heading: "Not found", Message: "This request is unknown."}
	changed := view.ResultData{Tone: view.ToneError, Heading: "Server or key changed",
		Message: "No rule was saved, because the server, its account or the key changed after this request. " +
			"Tell the AI client to try again, then decide the new request."}
	ch, key, err := ui.requestOf(ctx, user, id)
	if errors.Is(err, store.ErrNotFound) {
		return http.StatusNotFound, unknown, nil
	}
	if err != nil {
		return 0, unknown, err
	}
	servers, err := ui.userServers(ctx, user)
	if err != nil {
		return 0, unknown, err
	}
	target, ok := targetOf(servers, ch.Provider, ch.ToolName)
	if !ok {
		return http.StatusConflict, changed, nil
	}
	name := []rune(ch.ToolName)
	rule, err := ui.store.AllowPendingTool(ctx, id, target, store.ToolRule{ID: newRuleID(), UserID: user.ID,
		Name: string(name[:min(len(name), maxRuleNameLen)]), CreatedAt: time.Now().UTC()})
	switch {
	case errors.Is(err, store.ErrNotFound):
		return http.StatusConflict, changed, nil
	case errors.Is(err, store.ErrNotPending):
		return http.StatusGone, view.ResultData{Tone: view.ToneError, Heading: "No longer current",
			Message: "No rule was saved. This request was already decided, was replaced or has expired. " +
				"The portal shows the current state."}, nil
	case err != nil:
		return 0, unknown, err
	}
	ui.logger.Info("tool always allowed from a request", "rule", rule, "request", id, "key", key.ID,
		"tool", ch.ToolName, "user", user.Username)
	return http.StatusOK, view.ResultData{Tone: view.ToneOK, Heading: "Always allowed",
		Message: key.Label + " #" + key.Ref() + " can now call " + ch.ToolName + " without a code, until you remove " +
			"the rule. No session started. The AI client does not continue by itself: tell it to try again.",
		Link: whitelistPath + "#" + rule, LinkText: "View rule"}, nil
}

// requestOf loads a request on one of the user's keys.
func (ui *WebUI) requestOf(ctx context.Context, user *store.User, id string) (*store.Challenge, *store.Key, error) {
	ch, err := ui.store.ChallengeByID(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	key, err := ui.store.KeyByID(ctx, ch.KeyID)
	if err != nil {
		return nil, nil, err
	}
	if key.UserID == nil || *key.UserID != user.ID {
		return nil, nil, store.ErrNotFound
	}
	return ch, key, nil
}

// The portal has no live tool catalogue. Show read-only windows as conditional
// without opening connections to every server to find its current hints.
func markWhitelisted(keys []view.Key, rules []*store.ToolRule, servers []upstream.Reachable) {
	now := time.Now()
	active := make([]*store.ToolRule, 0, len(rules))
	for _, r := range rules {
		if r.Schedule == nil || r.Schedule.Active(now) {
			active = append(active, r)
		}
	}
	for i := range keys {
		k := &keys[i]
		k.Whitelisted, k.ReadOnlyWindow = false, false
		if k.Revoked {
			continue
		}
		for _, r := range active {
			if !ruleTargetsKey(k, r, servers) {
				continue
			}
			if r.Schedule != nil && r.Schedule.ReadOnly {
				k.ReadOnlyWindow = true
				continue
			}
			k.Whitelisted = true
			break
		}
	}
}

func ruleTargetsKey(k *view.Key, r *store.ToolRule, servers []upstream.Reachable) bool {
	covers := func(provider, server string) bool {
		return k.Has(server) && upstream.Reaches(servers, provider, server)
	}
	return (r.AllKeys || slices.Contains(r.KeyIDs, k.ID)) &&
		(slices.ContainsFunc(r.Tools, func(t store.ToolTarget) bool { return covers(t.Provider, t.Server) }) ||
			slices.ContainsFunc(r.Patterns, func(p store.ToolPattern) bool { return covers(p.Provider, p.Server) }))
}
