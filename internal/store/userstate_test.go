package store

import (
	"maps"
	"slices"
	"testing"
	"time"
)

// seedUserState gives a user a linked upstream, a key with a live session and
// one whose session is over.
func seedUserState(t *testing.T, st *Store, id string, now time.Time) {
	t.Helper()
	if err := st.CreateUser(t.Context(), &User{ID: id, Username: id, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveUpstreamToken(t.Context(), &UpstreamToken{Upstream: "for-" + id, UserID: id,
		AccessToken: "synthetic", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	for name, end := range map[string]time.Time{"-live": now.Add(time.Hour), "-over": now} {
		key := &Key{ID: id + name, Kind: KeyKindStatic, Label: name, SecretHash: id + name, CreatedAt: now, UserID: &id}
		if err := st.CreateKey(t.Context(), key); err != nil {
			t.Fatal(err)
		}
		sess := &Session{KeyID: key.ID, CreatedAt: now.Add(-time.Hour), ExpiresAt: end, Origin: OriginOTP}
		if err := st.GrantSession(t.Context(), sess, ""); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUserStateIsLimitedToTheUser(t *testing.T) {
	const first, second = "u_first", "u_second"
	st := openTest(t)
	now := time.Now().UTC()
	seedUserState(t, st, first, now)
	seedUserState(t, st, second, now)
	nobody := &Key{ID: "nobody", Kind: KeyKindStatic, SecretHash: "n", CreatedAt: now}
	if err := st.CreateKey(t.Context(), nobody); err != nil {
		t.Fatal(err)
	}
	keys, err := st.KeysOfUser(t.Context(), first)
	if err != nil || len(keys) != 2 || *keys[0].UserID != first || *keys[1].UserID != first {
		t.Errorf("keys: %d, %v", len(keys), err)
	}
	ends, err := st.SessionEnds(t.Context(), first, now)
	if err != nil || len(ends) != 1 || !ends[first+"-live"].Equal(now.Add(time.Hour)) {
		t.Errorf("sessions: %v, %v", ends, err)
	}
	linked, err := st.LinkedUpstreams(t.Context(), first)
	if err != nil || !slices.Equal(slices.Collect(maps.Keys(linked)), []string{"for-" + first}) {
		t.Errorf("linked: %v, %v", linked, err)
	}
}
