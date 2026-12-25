package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestKeyUpstreamsUpdateAndActivity(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	now := nowUTC()
	owner := "u_keyowner"
	if err := st.CreateUser(ctx, &User{ID: owner, Username: "keyowner", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	k := &Key{ID: "k_upd", Kind: KeyKindStatic, Label: "l", SecretHash: "h_upd", Upstreams: []string{"a"},
		TTLSeconds: 60, CreatedAt: now, UserID: &owner}
	if err := st.CreateKey(ctx, k); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateKeyUpstreams(ctx, k.ID, "u_other", []string{"b"}); err != ErrNotFound {
		t.Fatalf("non-owner update: want ErrNotFound, got %v", err)
	}
	if err := st.UpdateKeyUpstreams(ctx, k.ID, owner, []string{"b", "c"}); err != nil {
		t.Fatal(err)
	}
	assertKeyActivity(t, st, k.ID, now)
}

func assertKeyActivity(t *testing.T, st *Store, id string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	k := &Key{ID: id}
	used, ok := now.Add(time.Minute), now.Add(2*time.Minute)
	if err := st.MarkKeyUsed(ctx, k.ID, used); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkKeySuccess(ctx, k.ID, ok); err != nil {
		t.Fatal(err)
	}
	got, err := st.KeyByID(ctx, k.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.Upstreams, ",") != "b,c" {
		t.Fatalf("upstreams: %v", got.Upstreams)
	}
	if got.LastUsedAt == nil || !got.LastUsedAt.Equal(used) || got.LastSuccessAt == nil || !got.LastSuccessAt.Equal(ok) {
		t.Fatalf("activity: used=%v success=%v", got.LastUsedAt, got.LastSuccessAt)
	}
	all, err := st.ListKeys(ctx)
	if err != nil || len(all) != 1 || all[0].LastSuccessAt == nil {
		t.Fatalf("list keys must carry activity: %+v %v", all, err)
	}
}

func TestDeleteRevokedKeyKeepsAudit(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	now := nowUTC()
	owner := "u_delowner"
	if err := st.CreateUser(ctx, &User{ID: owner, Username: "delowner", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	k := &Key{ID: "k_del", Kind: KeyKindStatic, Label: "gone", SecretHash: "h_del", Upstreams: []string{},
		TTLSeconds: 60, CreatedAt: now, UserID: &owner}
	if err := st.CreateKey(ctx, k); err != nil {
		t.Fatal(err)
	}
	sess := &Session{KeyID: k.ID, Scope: AllServers(),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: "otp"}
	if err := st.GrantSession(ctx, sess, Grant{}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendAudit(ctx, &AuditEntry{ID: "a_del", UserID: owner, KeyID: k.ID, KeyLabel: k.Label,
		ToolName: "t", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteRevokedKey(ctx, k.ID, owner); err != ErrNotFound {
		t.Fatalf("active key must not be deletable: %v", err)
	}
	if err := st.RevokeKey(ctx, k.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteRevokedKey(ctx, k.ID, "u_someone"); err != ErrNotFound {
		t.Fatalf("foreign key must not be deletable: %v", err)
	}
	if err := st.DeleteRevokedKey(ctx, k.ID, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := st.KeyByID(ctx, k.ID); err != ErrNotFound {
		t.Fatalf("key must be gone: %v", err)
	}
	entries, err := st.ListAuditForUser(ctx, owner, AuditQuery{Limit: 10})
	if err != nil || len(entries) != 1 || entries[0].KeyLabel != "gone" {
		t.Fatalf("audit history must survive key deletion: %+v %v", entries, err)
	}
}

func TestRevokedKeyGetsNoSession(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	now := nowUTC()
	if err := st.CreateKey(ctx, newTestKey(testKeyID, "h", now)); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeKey(ctx, testKeyID, now); err != nil {
		t.Fatal(err)
	}
	sess := &Session{KeyID: testKeyID, Scope: AllServers(),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: OriginOTP}
	err := st.GrantSession(ctx, sess, Grant{})
	if err != ErrNotFound {
		t.Fatalf("revoked key: want ErrNotFound, got %v", err)
	}
	if _, err := st.SessionFor(ctx, testKeyID, Scope{}, now); err != ErrNotFound {
		t.Fatalf("revoked key must have no session: %v", err)
	}
}

func TestRevokeIsAtomic(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	now := nowUTC()
	if err := st.CreateKey(ctx, newTestKey(testKeyID, "h", now)); err != nil {
		t.Fatal(err)
	}
	sess := &Session{KeyID: testKeyID, Scope: AllServers(),
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), Origin: OriginOTP}
	_ = st.GrantSession(ctx, sess, Grant{})
	if _, err := st.db.ExecContext(ctx, `CREATE TRIGGER fail_supersede BEFORE UPDATE ON challenges
BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatal(err)
	}
	insertChallenges(t, st, []seedChallenge{{"c1", testKeyID, ChallengePending, now}})
	if err := st.RevokeKey(ctx, testKeyID, now); err == nil {
		t.Fatal("revoke must fail")
	}
	k, err := st.KeyByID(ctx, testKeyID)
	if err != nil || k.Revoked() {
		t.Fatalf("failed revoke must not leave the key revoked: %+v %v", k, err)
	}
	if _, err := st.SessionFor(ctx, testKeyID, Scope{}, now); err != nil {
		t.Fatalf("failed revoke must keep the session: %v", err)
	}
}
