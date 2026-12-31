package webui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func (e *ruleUI) editValue(id string) string {
	e.t.Helper()
	return fields(e.page("?edit=" + id)).Get("id")
}

func (e *ruleUI) removeValue(id string) string {
	e.t.Helper()
	row := section(e.t, e.page(""), `id="remove-`+id+`"`, "</form>")
	_, input, ok := strings.Cut(row, `name="id" value="`)
	if !ok {
		e.t.Fatal("no rule in removal confirmation")
	}
	value, _, _ := strings.Cut(input, `"`)
	return value
}

func TestRuleRejectsStaleAttachmentAndDelete(t *testing.T) {
	e := newRuleUI(t)
	window := e.addLunch()
	f := e.form(scopeAll)
	f.Set(scheduleKey, "")
	if code, _ := e.save(f); code != http.StatusSeeOther {
		t.Fatal(code)
	}
	id := e.rules(testAlice)[0].ID
	f.Set("id", e.editValue(id))
	remove := url.Values{"id": {e.removeValue(id)}}
	narrow := e.form(scopeSelected, aliceKey)
	narrow.Set("id", e.editValue(id))
	narrow.Set(scheduleKey, "")
	if code, _ := e.save(narrow); code != http.StatusSeeOther {
		t.Fatal(code)
	}

	f.Set(scheduleKey, window)
	f.Set(previewField, "1")
	if code, _ := e.save(f); code != http.StatusConflict {
		t.Errorf("stale preview: %d", code)
	}
	f.Del(previewField)
	if code, _ := e.save(f); code != http.StatusConflict {
		t.Errorf("stale schedule attachment: %d", code)
	}
	if code, _ := postForm(t, e.ts, e.alice, whitelistPath+"/delete", remove); code != http.StatusConflict {
		t.Errorf("stale delete: %d", code)
	}
	if got := e.rules(testAlice); !isNarrow(got, e.target(lampTool)) || got[0].Schedule != nil {
		t.Fatal("stale form changed the narrowed rule")
	}
}

func TestRuleRemovalRejectsChangedSchedule(t *testing.T) {
	e := newRuleUI(t)
	f := e.form(scopeAll)
	f.Set(scheduleKey, e.addLunch())
	if code, _ := e.save(f); code != http.StatusSeeOther {
		t.Fatal(code)
	}
	rule := e.rules(testAlice)[0]
	remove := url.Values{"id": {e.removeValue(rule.ID)}}
	rule.Schedule.ReadOnly = false
	if err := e.st.SaveSchedule(t.Context(), rule.Schedule); err != nil {
		t.Fatal(err)
	}
	if code, _ := postForm(t, e.ts, e.alice, whitelistPath+"/delete", remove); code != http.StatusConflict {
		t.Fatalf("delete after schedule change: %d", code)
	}
	remove.Set("id", e.removeValue(rule.ID))
	if code, _ := postForm(t, e.ts, e.alice, whitelistPath+"/delete", remove); code != http.StatusSeeOther {
		t.Fatalf("delete after review: %d", code)
	}
}

func TestRuleVersionIsBoundToOneRule(t *testing.T) {
	e := newRuleUI(t)
	f := e.form(scopeAll)
	for range 2 {
		if code, _ := e.save(f); code != http.StatusSeeOther {
			t.Fatal(code)
		}
	}
	rules := e.rules(testAlice)
	id := rules[0].ID
	other := strings.Replace(e.editValue(rules[1].ID), rules[1].ID, id, 1)
	for _, value := range []string{id, other, e.editValue(id) + "x"} {
		f.Set("id", value)
		for _, path := range []string{whitelistPath, whitelistPath + "/delete"} {
			if code, _ := postForm(t, e.ts, e.alice, path, f); code != http.StatusConflict {
				t.Errorf("unverified rule version at %s: %d", path, code)
			}
		}
	}
}
