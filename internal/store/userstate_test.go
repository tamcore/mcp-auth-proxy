package store

import (
	"errors"
	"maps"
	"slices"
	"strings"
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
		sess := &Session{KeyID: key.ID, Scope: AllServers(),
			CreatedAt: now.Add(-time.Hour), ExpiresAt: end, Origin: OriginOTP}
		if err := st.GrantSession(t.Context(), sess, Grant{}); err != nil {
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
	open, err := st.SessionsOfUser(t.Context(), first, now)
	live := open[first+"-live"]
	if err != nil || len(open) != 1 || len(live) != 1 || !live[0].ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Errorf("sessions: %v, %v", open, err)
	}
	linked, err := st.LinkedUpstreams(t.Context(), first)
	if err != nil || !slices.Equal(slices.Collect(maps.Keys(linked)), []string{"for-" + first}) {
		t.Errorf("linked: %v, %v", linked, err)
	}
}

func TestUserStateUsesTheOwnerIndexes(t *testing.T) {
	st := openTest(t)
	for query, index := range map[string]string{
		`SELECT upstream FROM upstream_tokens WHERE user_id = 'u'`:                             "idx_upstream_tokens_user",
		`SELECT id FROM keys WHERE user_id = 'u' ORDER BY created_at DESC`:                     "idx_keys_user",
		`SELECT s.key_id FROM sessions s JOIN keys k ON k.id = s.key_id WHERE k.user_id = 'u'`: "idx_keys_user",
	} {
		rows, err := st.DB().QueryContext(t.Context(), `EXPLAIN QUERY PLAN `+query)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, unused int
			var step string
			if err := rows.Scan(&id, &parent, &unused, &step); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, step)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			t.Fatal(err)
		}
		all := strings.Join(plan, "; ")
		if !strings.Contains(all, index+" (user_id=?)") || strings.Contains(all, "SCAN") {
			t.Errorf("%s does not search by the owner: %s", query, all)
		}
	}
}
