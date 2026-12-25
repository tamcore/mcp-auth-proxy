package gate

import (
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	ownedKeyID = "k_owned"
	ownerID    = "u_1"
)

// newOwnedKey stores a key with the given TTL that its owner can edit.
func (e *testEnv) newOwnedKey(t *testing.T, ttl time.Duration) *store.Key {
	t.Helper()
	uid := ownerID
	if err := e.st.CreateUser(t.Context(), &store.User{ID: uid, Username: "alice", CreatedAt: e.now}); err != nil {
		t.Fatal(err)
	}
	key := &store.Key{ID: ownedKeyID, Kind: store.KeyKindStatic, Label: "owned", SecretHash: "h2",
		Upstreams: []string{echo}, TTLSeconds: int64(ttl / time.Second), CreatedAt: e.now, UserID: &uid}
	if err := e.st.CreateKey(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	return key
}

func (e *testEnv) setTTL(t *testing.T, ttl time.Duration) {
	t.Helper()
	if err := e.st.UpdateKeyTTL(t.Context(), ownedKeyID, ownerID, int64(ttl/time.Second)); err != nil {
		t.Fatal(err)
	}
}

func (e *testEnv) storedExpiry(t *testing.T) time.Time {
	t.Helper()
	sess, err := e.st.SessionFor(t.Context(), ownedKeyID, echoScope(), e.now)
	if err != nil {
		t.Fatal(err)
	}
	return sess.ExpiresAt
}

// grantPaths are the ways to a session. Each one gets the key as it was loaded
// before the edit and returns the expiry reported to the caller.
func grantPaths() map[string]func(*testing.T, *testEnv, *store.Key) time.Time {
	return map[string]func(*testing.T, *testEnv, *store.Key) time.Time{
		"one-time code": func(t *testing.T, e *testEnv, stale *store.Key) time.Time {
			t.Helper()
			if _, err := e.gate.Block(t.Context(), stale, tool("t")); err != nil {
				t.Fatal(err)
			}
			got, err := e.gate.Verify(t.Context(), stale, e.ntf.last().PendingOTP)
			if err != nil {
				t.Fatal(err)
			}
			return got.Expires
		},
		"notification": func(t *testing.T, e *testEnv, stale *store.Key) time.Time {
			t.Helper()
			if _, err := e.gate.Block(t.Context(), stale, tool("t")); err != nil {
				t.Fatal(err)
			}
			id := e.ntf.last().ID
			if _, err := e.gate.Approve(t.Context(), id, e.gate.sig(id)); err != nil {
				t.Fatal(err)
			}
			return e.storedExpiry(t)
		},
		"portal": func(t *testing.T, e *testEnv, stale *store.Key) time.Time {
			t.Helper()
			got, err := e.gate.Authorize(t.Context(), stale, store.AllServers(), time.Time{}, false)
			if err != nil {
				t.Fatal(err)
			}
			return got.Expires
		},
	}
}

func TestGrantUsesTheCurrentKeyTTL(t *testing.T) {
	for path, grant := range grantPaths() {
		for name, tc := range map[string]struct{ before, after, want time.Duration }{
			"unchanged":        {time.Hour, time.Hour, time.Hour},
			"shorter":          {time.Hour, 5 * time.Minute, 5 * time.Minute},
			"longer":           {time.Hour, 12 * time.Hour, 12 * time.Hour},
			"reset to default": {time.Hour, 0, 8 * time.Hour},
			"set from default": {0, time.Hour, time.Hour},
		} {
			t.Run(path+"/"+name, func(t *testing.T) {
				e := newTestEnv(t)
				stale := e.newOwnedKey(t, tc.before)
				e.setTTL(t, tc.after)
				got := grant(t, e, stale)
				if want := e.now.Add(tc.want); !got.Equal(want) {
					t.Errorf("granted until %v, want %v", got, want)
				}
				if stored := e.storedExpiry(t); !stored.Equal(got) {
					t.Errorf("stored expiry %v, reported %v", stored, got)
				}
			})
		}
	}
}

func TestTTLEditKeepsTheLiveSession(t *testing.T) {
	e := newTestEnv(t)
	key := e.newOwnedKey(t, time.Hour)
	want, err := e.gate.Authorize(t.Context(), key, store.AllServers(), time.Time{}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, ttl := range []time.Duration{12 * time.Hour, 5 * time.Minute, 0} {
		e.setTTL(t, ttl)
		if got := e.storedExpiry(t); !got.Equal(want.Expires) {
			t.Fatalf("ttl %v moved the live session to %v, want %v", ttl, got, want.Expires)
		}
	}
}

func TestOneOffEndIgnoresTheKeyTTL(t *testing.T) {
	e := newTestEnv(t)
	key := e.newOwnedKey(t, time.Hour)
	e.setTTL(t, 5*time.Minute)
	want := e.now.Add(13 * time.Hour)
	got, err := e.gate.Authorize(t.Context(), key, store.AllServers(), want, false)
	if err != nil {
		t.Fatal(err)
	}
	if stored := e.storedExpiry(t); !got.Expires.Equal(want) || !stored.Equal(want) {
		t.Fatalf("one-off end: granted %v, stored %v, want %v", got, stored, want)
	}
}
