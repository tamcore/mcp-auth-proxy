package gate

import (
	"context"
	"testing"
	"time"
)

func TestAuthorizeUsesKeyTTLOrOneOffDuration(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		override time.Duration
		want     time.Duration
	}{
		{"key ttl", 0, 8 * time.Hour},
		{"one-off", 13 * time.Hour, 13 * time.Hour},
	} {
		got, err := e.gate.Authorize(ctx, e.key, tc.override)
		if err != nil {
			t.Fatal(err)
		}
		if want := e.now.Add(tc.want); !got.Equal(want) {
			t.Fatalf("%s: expires %v, want %v", tc.name, got, want)
		}
		sess, err := e.st.GetSession(ctx, e.key.ID, e.now)
		if err != nil || !sess.ExpiresAt.Equal(got) {
			t.Fatalf("%s: stored session %v, %v", tc.name, sess, err)
		}
	}
}
