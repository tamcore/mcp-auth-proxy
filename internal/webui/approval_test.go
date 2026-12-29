package webui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const shortPreset = "1m30s"

func TestPortalPendingDuration(t *testing.T) {
	for action, scope := range map[string]string{"approve": lamp, "approve-all": "all servers"} {
		e := newScopeUI(t)
		ch := e.block(lampTool)
		path := "/portal/pending/" + ch.ID + "/" + action
		page := portalBody(t, e.ts, e.alice)
		for _, text := range []string{`name="duration"`, `value="default">Default (8h)`, `value="1m30s"`, `value="24h"`} {
			if strings.Count(page, text) != 1 {
				t.Errorf("want %q once per request", text)
			}
		}
		form := url.Values{durationField: {"24h"}, "id": {aliceTablet}, sessionField: {sessionAll}}
		if code, _ := postForm(t, e.ts, e.cookie(testBob), path, form); code != http.StatusNotFound {
			t.Errorf("bob: %d", code)
		}
		invalid := [][]string{{""}, {"0s"}, {"-1h"}, {"1.5s"}, {"169h"}, {"2h"}, {shortPreset, shortPreset}, {"bad"}}
		for _, bad := range invalid {
			e.post("invalid", path, url.Values{durationField: bad}, http.StatusBadRequest)
		}
		e.post("query", path+"?duration=24h", nil, http.StatusBadRequest)
		e.wantStatus(ch.ID, store.ChallengePending)
		e.wantOpen("refused", "")
		body := e.post("approved", path, form, http.StatusOK)
		if !strings.Contains(body, `data-testid="session"`) {
			t.Error("missing grant details")
		}
		e.wantStatus(ch.ID, store.ChallengeApproved)
		e.wantOpen("approved", scope)
		if left := time.Until(e.ends()[scope]); left > 24*time.Hour || left < 24*time.Hour-time.Minute {
			t.Errorf("session lasts %v", left)
		}
		e.post("replay", path, url.Values{durationField: {shortPreset}}, http.StatusGone)
		if len(e.rules(testAlice)) != 0 {
			t.Error("approval created a rule")
		}
	}
}

func TestPortalPendingDefault(t *testing.T) {
	e := newScopeUI(t)
	ch := e.block(lampTool)
	if err := e.st.UpdateKeyTTL(t.Context(), aliceKey, "u_"+testAlice, 300); err != nil {
		t.Fatal(err)
	}
	e.post("default", "/portal/pending/"+ch.ID+"/approve", url.Values{durationField: {"default"}}, http.StatusOK)
	if left := time.Until(e.ends()[lamp]); left > 5*time.Minute || left < 4*time.Minute {
		t.Errorf("session lasts %v", left)
	}
}

func TestPendingApprovalAfterRevocationOrDisable(t *testing.T) {
	for _, disable := range []bool{false, true} {
		e := newScopeUI(t)
		ch := e.block(lampTool)
		var err error
		want := http.StatusNotFound
		if disable {
			err = e.st.SetUserDisabled(t.Context(), "u_"+testAlice, true, time.Now())
			want = http.StatusFound
		} else {
			err = e.st.RevokeKey(t.Context(), aliceKey, time.Now())
		}
		if err != nil {
			t.Fatal(err)
		}
		e.post("closed", "/portal/pending/"+ch.ID+"/approve", url.Values{durationField: {shortPreset}}, want)
		e.wantStatus(ch.ID, store.ChallengeSuperseded)
		e.wantOpen("closed", "")
	}
}

func TestPendingApprovalWithoutPresets(t *testing.T) {
	st, ts, g := newTestUIGate(t, func(cfg *config.Config) { cfg.ApprovalDurations = nil })
	seedTwins(t, st, g, time.Now().UTC())
	cookie := login(t, ts, testAlice, linkPw)
	page := portalBody(t, ts, cookie)
	hidden := strings.Count(page, `<label class="min-w-0" hidden>`)
	if hidden != 2 || strings.Count(page, "Approve echo only · 1m30s") != 2 {
		t.Fatal("expected only the key default")
	}
	ch, err := st.PendingChallengeAny(t.Context(), legacyID)
	if err != nil {
		t.Fatal(err)
	}
	path := "/portal/pending/" + ch.ID + "/approve"
	preset := url.Values{durationField: {shortPreset}}
	if status, _ := postForm(t, ts, cookie, path, preset); status != http.StatusBadRequest {
		t.Errorf("stale preset: %d", status)
	}
	if status, _ := postForm(t, ts, cookie, path, nil); status != http.StatusOK {
		t.Errorf("default: %d", status)
	}
}
