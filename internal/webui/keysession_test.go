package webui

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	tomorrow10 = "2026-12-24T10:00"
	tooLong    = "169h"
)

func TestParseOneOffSession(t *testing.T) {
	now := time.Date(2026, 12, 23, 21, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		form    url.Values
		want    time.Time
		wantErr bool
	}{
		{name: "none", form: url.Values{}},
		{name: "duration", form: url.Values{fieldFor: {"12h"}}, want: now.Add(12 * time.Hour)},
		{name: "until without js is utc", form: url.Values{fieldUntil: {tomorrow10}},
			want: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)},
		{name: "until with seconds", form: url.Values{fieldUntil: {tomorrow10 + ":30"}},
			want: time.Date(2026, 12, 24, 10, 0, 30, 0, time.UTC)},
		{name: "until instant from js wins",
			form: url.Values{fieldUntil: {tomorrow10}, fieldUntilAt: {"2026-12-24T09:00:00Z"}},
			want: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)},
		{name: "until instant with offset",
			form: url.Values{fieldUntil: {tomorrow10}, fieldUntilAt: {"2026-12-24T10:00:00+05:45"}},
			want: time.Date(2026, 12, 24, 4, 15, 0, 0, time.UTC)},
		{name: "custom form empty", form: url.Values{"one_off": {"1"}}, wantErr: true},
		{name: "both", form: url.Values{fieldFor: {"1h"}, fieldUntil: {tomorrow10}}, wantErr: true},
		{name: "duration too long", form: url.Values{fieldFor: {tooLong}}, wantErr: true},
		{name: "duration garbage", form: url.Values{fieldFor: {"soon"}}, wantErr: true},
		{name: "until past", form: url.Values{fieldUntil: {"2026-12-23T20:00"}}, wantErr: true},
		{name: "until too far", form: url.Values{fieldUntil: {"2027-01-01T10:00"}}, wantErr: true},
		{name: "until garbage", form: url.Values{fieldUntil: {"tomorrow"}}, wantErr: true},
		{name: "until instant garbage", form: url.Values{fieldUntil: {tomorrow10}, fieldUntilAt: {"x"}}, wantErr: true},
	} {
		got, err := parseOneOffSession(tc.form, now)
		if (err != nil) != tc.wantErr || !got.Equal(tc.want) {
			t.Errorf("%s: got %v, %v; want %v, err %v", tc.name, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestAuthorizeKeyOneOffDuration(t *testing.T) {
	st, ts := newLinkUI(t, "https://idp/token")
	ctx := context.Background()
	uid := linkUserID
	now := time.Now().UTC()
	key := &store.Key{ID: "k_once", Kind: store.KeyKindStatic, Label: "once", SecretHash: "h_once",
		Upstreams: []string{testEcho}, TTLSeconds: 600, CreatedAt: now, UserID: &uid}
	if err := st.CreateKey(ctx, key); err != nil {
		t.Fatal(err)
	}
	bob := login(t, ts, testBob, linkPw)
	if code, _ := postForm(t, ts, bob, "/portal/key/authorize",
		url.Values{"id": {key.ID}, sessionField: {sessionAll}, fieldFor: {tooLong}}); code != http.StatusBadRequest {
		t.Fatalf("out-of-range duration: want 400, got %d", code)
	}
	if code, _ := postForm(t, ts, bob, "/portal/key/authorize",
		url.Values{"id": {key.ID}, sessionField: {sessionAll}, fieldFor: {"12h"}}); code != http.StatusSeeOther {
		t.Fatalf("one-off authorize: want 303, got %d", code)
	}
	sess, err := st.SessionFor(ctx, key.ID, store.Scope{}, now)
	if err != nil {
		t.Fatalf("session must exist: %v", err)
	}
	if d := sess.ExpiresAt.Sub(now); d < 11*time.Hour || d > 13*time.Hour {
		t.Fatalf("session must follow the one-off duration, got %v", d)
	}
	if got, _ := st.KeyByID(ctx, key.ID); got.TTLSeconds != 600 {
		t.Fatalf("one-off duration must not change the key TTL, got %d", got.TTLSeconds)
	}
}
