package store

import (
	"path/filepath"
	"slices"
	"testing"
	"time"
)

const (
	cfgAlice = "alice"
	cfgBob   = "bob"
	cfgCarol = "carol"
)

// boot opens the database again, as a restart does, and applies the config.
func boot(t *testing.T, path string, users, admins []string, check func(*Store)) {
	t.Helper()
	st, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, err := st.EnsureConfigUsers(t.Context(), users, admins, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	check(st)
}

func adminNames(t *testing.T, st *Store) []string {
	t.Helper()
	users, err := st.ListUsers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, u := range users {
		if u.Admin {
			out = append(out, u.Username)
		}
	}
	return out
}

func TestConfiguredAdminsAreAuthoritativeAcrossBoots(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.db")
	for _, tc := range []struct {
		name          string
		users, admins []string
	}{
		{"first start", []string{cfgAlice, cfgBob}, []string{cfgAlice}},
		{"same config", []string{cfgAlice, cfgBob}, []string{cfgAlice}},
		{"changed admin, former one stays a user", []string{cfgAlice, cfgBob}, []string{cfgBob}},
		{"two admins", []string{cfgAlice, cfgBob}, []string{cfgAlice, cfgBob}},
		{"omitted admin", []string{cfgBob, cfgCarol}, []string{cfgCarol}},
		{"restored as a user", []string{cfgAlice, cfgBob, cfgCarol}, []string{cfgCarol}},
		{"restored as an admin", []string{cfgAlice, cfgBob, cfgCarol}, []string{cfgAlice, cfgCarol}},
		{"no admins", []string{cfgAlice}, nil},
		{"no users", nil, nil},
	} {
		for range 2 { // the second pass must change nothing
			boot(t, path, tc.users, tc.admins, func(st *Store) {
				if got := adminNames(t, st); !slices.Equal(got, tc.admins) {
					t.Fatalf("%s: stored admins %v, want %v", tc.name, got, tc.admins)
				}
			})
		}
	}
}

func TestRoleReconciliationKeepsAccountState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.db")
	now := time.Now().UTC().Truncate(time.Second)
	var before *User
	boot(t, path, []string{cfgAlice, cfgBob}, []string{cfgAlice, cfgBob}, func(st *Store) {
		alice, err := st.UserByName(t.Context(), cfgAlice)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.SetUserPassword(t.Context(), alice.ID, "hash", now); err != nil {
			t.Fatal(err)
		}
		if err := st.SetUserDisabled(t.Context(), alice.ID, true, now); err != nil {
			t.Fatal(err)
		}
		entry := &AuditEntry{ID: "a_1", UserID: alice.ID, KeyID: "k", KeyLabel: "k", ToolName: "t",
			Arguments: "{}", CreatedAt: now}
		if err := st.AppendAudit(t.Context(), entry); err != nil {
			t.Fatal(err)
		}
		if before, err = st.UserByName(t.Context(), cfgAlice); err != nil {
			t.Fatal(err)
		}
	})
	for _, tc := range []struct {
		users, admins []string
		admin         bool
	}{
		{[]string{cfgBob}, []string{cfgBob}, false},
		{[]string{cfgAlice, cfgBob}, []string{cfgAlice, cfgBob}, true},
	} {
		boot(t, path, tc.users, tc.admins, func(st *Store) {
			got, err := st.UserByName(t.Context(), cfgAlice)
			if err != nil {
				t.Fatal(err)
			}
			if got.Admin != tc.admin || !got.Disabled || got.ID != before.ID || got.PasswordHash != before.PasswordHash ||
				!got.SessionsSince.Equal(*before.SessionsSince) {
				t.Fatalf("users %v: account %+v, before %+v", tc.users, got, before)
			}
			if log, err := st.ListAuditForUser(t.Context(), got.ID, AuditQuery{Limit: 10}); err != nil || len(log) != 1 {
				t.Fatalf("audit history: %d entries, %v", len(log), err)
			}
		})
	}
}
