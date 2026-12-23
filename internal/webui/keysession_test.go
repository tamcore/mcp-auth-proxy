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
		name, dur, until, tz string
		want                 time.Duration
		wantErr              bool
	}{
		{name: "none"},
		{name: "duration", dur: "12h", want: 12 * time.Hour},
		{name: "until utc", until: tomorrow10, want: 13 * time.Hour},
		{name: "until with offset", until: tomorrow10, tz: "60", want: 12 * time.Hour},
		{name: "until with seconds", until: "2026-12-24T10:00:30", want: 13*time.Hour + 30*time.Second},
		{name: "both", dur: "1h", until: tomorrow10, wantErr: true},
		{name: "for too long", dur: tooLong, wantErr: true},
		{name: "for garbage", dur: "soon", wantErr: true},
		{name: "until past", until: "2026-12-23T20:00", wantErr: true},
		{name: "until too far", until: "2027-01-01T10:00", wantErr: true},
		{name: "until garbage", until: "tomorrow", wantErr: true},
		{name: "tz garbage", until: tomorrow10, tz: "x", wantErr: true},
		{name: "tz out of range", until: tomorrow10, tz: "900", wantErr: true},
	} {
		got, err := parseOneOffSession(tc.dur, tc.until, tc.tz, now)
		if (err != nil) != tc.wantErr || got != tc.want {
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
		url.Values{"id": {key.ID}, "for": {tooLong}}); code != http.StatusBadRequest {
		t.Fatalf("out-of-range duration: want 400, got %d", code)
	}
	if code, _ := postForm(t, ts, bob, "/portal/key/authorize",
		url.Values{"id": {key.ID}, "for": {"12h"}}); code != http.StatusSeeOther {
		t.Fatalf("one-off authorize: want 303, got %d", code)
	}
	sess, err := st.GetSession(ctx, key.ID, now)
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
