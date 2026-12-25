package store

import (
	"context"
	"testing"
	"time"
)

func TestUserNotifyRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	now := nowUTC()
	if err := st.CreateUser(ctx, &User{ID: "u_n", Username: "n", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetUserNotify(ctx, "u_n"); err != ErrNotFound {
		t.Fatalf("unset: want ErrNotFound, got %v", err)
	}
	want := &UserNotify{UserID: "u_n", URL: "https://ntfy.example", Topic: "t1", Token: "tk_1"}
	if err := st.SaveUserNotify(ctx, want); err != nil {
		t.Fatal(err)
	}
	want.Topic = "t2"
	if err := st.SaveUserNotify(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetUserNotify(ctx, "u_n")
	if err != nil || got.URL != want.URL || got.Topic != "t2" || got.Token != "tk_1" {
		t.Fatalf("got %+v %v", got, err)
	}
	if err := st.DeleteUserNotify(ctx, "u_n"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetUserNotify(ctx, "u_n"); err != ErrNotFound {
		t.Fatalf("after delete: %v", err)
	}
}

func TestPendingChallengesForUser(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	now := nowUTC()
	for _, uid := range []string{"u_p", "u_q"} {
		if err := st.CreateUser(ctx, &User{ID: uid, Username: uid, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		owner := uid
		k := &Key{ID: "k_" + uid, Kind: KeyKindStatic, Label: "lbl_" + uid, SecretHash: "h_" + uid,
			Upstreams: []string{}, TTLSeconds: 60, CreatedAt: now, UserID: &owner}
		if err := st.CreateKey(ctx, k); err != nil {
			t.Fatal(err)
		}
	}
	pending := func(id, key string, ttl time.Duration) *Challenge {
		return &Challenge{ID: id, KeyID: key, OTPHash: "x", ToolName: "t", Status: ChallengePending,
			CreatedAt: now, ExpiresAt: now.Add(ttl)}
	}
	for _, ch := range []*Challenge{
		pending("c_old", "k_u_p", -time.Minute),
		pending("c_live", "k_u_p", time.Minute),
		pending("c_other", "k_u_q", time.Minute),
	} {
		if err := st.CreateChallenge(ctx, ch); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.PendingChallengesForUser(ctx, "u_p", now)
	if err != nil || len(got) != 1 || got[0].ID != "c_live" || got[0].KeyLabel != "lbl_u_p" {
		t.Fatalf("pending for u_p: %+v %v", got, err)
	}
}

func TestPendingChallengesAreListedOldestFirst(t *testing.T) {
	st := openTest(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	owner := "u_order"
	if err := st.CreateUser(t.Context(), &User{ID: owner, Username: owner, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	// The stored text of the times does not sort: a whole second has no fraction.
	want := []string{"c_3", "c_1", "c_2"}
	for i, id := range want {
		at := now.Add(time.Duration(i) * 500 * time.Millisecond)
		k := &Key{ID: "k" + id, Kind: KeyKindStatic, Label: id, SecretHash: "h" + id, CreatedAt: now, UserID: &owner}
		if err := st.CreateKey(t.Context(), k); err != nil {
			t.Fatal(err)
		}
		ch := newTestChallenge(id, "x", "t", at, now.Add(time.Minute))
		ch.KeyID = k.ID
		if err := st.CreateChallenge(t.Context(), ch); err != nil {
			t.Fatal(err)
		}
		got, err := st.PendingChallengesForUser(t.Context(), owner, now)
		if err != nil || len(got) != i+1 {
			t.Fatalf("%d requests, %v, want %d", len(got), err, i+1)
		}
		for j, p := range got {
			if p.ID != want[j] {
				t.Errorf("place %d of %d: %s, want %s", j, i+1, p.ID, want[j])
			}
		}
	}
}
