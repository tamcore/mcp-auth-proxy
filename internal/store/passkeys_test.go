package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPasskeysPerUser(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	now := nowUTC()
	owner := &User{ID: "u_pk"}
	for _, uid := range []string{"u_pk", "u_other"} {
		if err := st.CreateUser(ctx, &User{ID: uid, Username: uid, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	pk := &Passkey{ID: []byte{1, 2, 3}, Name: testLabel, Credential: `{"id":"AQID"}`, CreatedAt: now}
	if err := st.AddPasskey(ctx, owner, pk); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListPasskeys(ctx, "u_pk")
	if err != nil || len(list) != 1 || list[0].Name != testLabel || list[0].LastUsedAt != nil {
		t.Fatalf("list: %+v %v", list, err)
	}
	assertPasskeyUseAndDelete(t, st, pk, now)
}

func TestSessionsSince(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	now := nowUTC()
	if err := st.CreateUser(ctx, &User{ID: "u_ss", Username: "ss", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if u, _ := st.UserByID(ctx, "u_ss"); u.SessionsSince != nil {
		t.Fatal("new user has no session cutoff")
	}
	if err := st.SetSessionsSince(ctx, "u_ss", now); err != nil {
		t.Fatal(err)
	}
	if u, _ := st.UserByID(ctx, "u_ss"); u.SessionsSince == nil || !u.SessionsSince.Equal(now) {
		t.Fatalf("cutoff: %+v", u)
	}
}

func assertPasskeyUseAndDelete(t *testing.T, st *Store, pk *Passkey, now time.Time) {
	t.Helper()
	ctx := context.Background()
	used := now.Add(time.Minute)
	if err := st.MarkPasskeyUsed(ctx, pk.ID, `{"id":"AQID","n":2}`, used); err != nil {
		t.Fatal(err)
	}
	got, err := st.PasskeyByID(ctx, pk.ID)
	if err != nil || got.Credential != `{"id":"AQID","n":2}` || got.LastUsedAt == nil || !got.LastUsedAt.Equal(used) {
		t.Fatalf("after use: %+v %v", got, err)
	}
	if err := st.DeletePasskey(ctx, "u_other", pk.ID); err != ErrNotFound {
		t.Fatalf("foreign delete: want ErrNotFound, got %v", err)
	}
	if err := st.DeletePasskey(ctx, "u_pk", pk.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PasskeyByID(ctx, pk.ID); err != ErrNotFound {
		t.Fatalf("deleted: %v", err)
	}
	if err := st.MarkPasskeyUsed(ctx, pk.ID, "{}", used); err != ErrNotFound {
		t.Fatalf("use of a deleted passkey: want ErrNotFound, got %v", err)
	}
}

func TestPasskeyIsNotAddedAfterAnAccountChange(t *testing.T) {
	now := nowUTC()
	for name, change := range map[string]func(*Store) error{
		"password": func(s *Store) error {
			_, err := s.SetUserPassword(t.Context(), &User{ID: "u_race", PasswordHash: "old"}, "new", now)
			return err
		},
		"disable": func(s *Store) error { return s.SetUserDisabled(t.Context(), "u_race", true, now) },
		"disable and enable": func(s *Store) error {
			return errors.Join(s.SetUserDisabled(t.Context(), "u_race", true, now),
				s.SetUserDisabled(t.Context(), "u_race", false, now))
		},
		"logout": func(s *Store) error { return s.SetSessionsSince(t.Context(), "u_race", now) },
	} {
		st := openTest(t)
		user := &User{ID: "u_race", Username: "race", PasswordHash: "old", CreatedAt: now}
		if err := st.CreateUser(t.Context(), user); err != nil {
			t.Fatal(err)
		}
		if err := change(st); err != nil {
			t.Fatal(err)
		}
		pk := &Passkey{ID: []byte{9}, Name: testLabel, Credential: "{}", CreatedAt: now}
		if err := st.AddPasskey(t.Context(), user, pk); err != ErrNotFound {
			t.Errorf("%s: want ErrNotFound, got %v", name, err)
		}
		if list, err := st.ListPasskeys(t.Context(), user.ID); err != nil || len(list) != 0 {
			t.Errorf("%s: %d passkeys, %v", name, len(list), err)
		}
	}
}

func TestResetRemovesThePasskeysOfThatUserOnly(t *testing.T) {
	now := nowUTC()
	st := openTest(t)
	users := []*User{{ID: "u_reset", Username: "reset", PasswordHash: "h", CreatedAt: now},
		{ID: "u_keep", Username: "keep", PasswordHash: "h", CreatedAt: now}}
	for i, u := range users {
		if err := st.CreateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
		pk := &Passkey{ID: []byte{byte(i)}, Name: testLabel, Credential: "{}", CreatedAt: now}
		if err := st.AddPasskey(t.Context(), u, pk); err != nil {
			t.Fatal(err)
		}
	}
	token, err := st.CreateInvite(t.Context(), users[0].ID, now)
	if err != nil {
		t.Fatal(err)
	}
	count := func(u *User) int {
		list, err := st.ListPasskeys(t.Context(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	if count(users[0]) != 1 {
		t.Fatal("an unused link removed the passkey")
	}
	if _, err := st.ConsumeInvite(t.Context(), token, "new", now, now); err != nil {
		t.Fatal(err)
	}
	if count(users[0]) != 0 || count(users[1]) != 1 {
		t.Fatalf("passkeys after the reset: %d and %d, want 0 and 1", count(users[0]), count(users[1]))
	}
}
