package gate

import (
	"context"
	"testing"
	"time"
)

func TestAuthorizeUsesKeyTTLOrOneOffEnd(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	key := *e.key
	key.TTLSeconds = 3600
	for _, tc := range []struct {
		name        string
		until, want time.Time
	}{
		{"key ttl", time.Time{}, e.now.Add(time.Hour)},
		{"one-off", e.now.Add(13 * time.Hour), e.now.Add(13 * time.Hour)},
	} {
		got, err := e.gate.Authorize(ctx, &key, tc.until)
		if err != nil {
			t.Fatal(err)
		}
		if !got.Equal(tc.want) {
			t.Fatalf("%s: expires %v, want %v", tc.name, got, tc.want)
		}
		sess, err := e.st.GetSession(ctx, key.ID, e.now)
		if err != nil || !sess.ExpiresAt.Equal(got) {
			t.Fatalf("%s: stored session %v, %v", tc.name, sess, err)
		}
	}
}
