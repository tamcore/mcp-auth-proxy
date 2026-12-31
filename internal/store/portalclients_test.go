package store

import (
	"errors"
	"testing"
	"time"
)

func TestPortalClientRevisionsAndOrigins(t *testing.T) {
	ctx, st, now := t.Context(), openTest(t), nowUTC()
	c := &OAuthClient{ClientID: "vibe", Name: "Vibe CLI", RedirectURIs: []string{"http://127.0.0.1:47823/callback"},
		CreatedAt: now}
	if err := st.CreatePortalClient(ctx, c, "first"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertOAuthClient(ctx, c); err == nil {
		t.Fatal("config took over portal client")
	}
	if err := st.PruneOAuthClients(ctx, []string{}, now); err != nil {
		t.Fatal(err)
	}
	clients, err := st.ListOAuthClients(ctx)
	if err != nil || len(clients) != 1 || clients[0].PortalRevision == "" {
		t.Fatalf("clients: %v %v", clients, err)
	}
	saved := clients[0]
	saved.Name = "Edited"
	if err := st.EditPortalClient(ctx, saved); err != nil {
		t.Fatal(err)
	}
	if err := st.EditPortalClient(ctx, saved); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale edit: %v", err)
	}
	if err := st.DeletePortalClient(ctx, saved.ClientID, saved.PortalRevision, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale delete: %v", err)
	}
	got, err := st.OAuthClientByID(ctx, c.ClientID)
	if err != nil || got.Name != saved.Name || got.PortalRevision == saved.PortalRevision {
		t.Fatalf("%v %v", got, err)
	}
	if err := st.DeletePortalClient(ctx, got.ClientID, got.PortalRevision, now); err != nil {
		t.Fatal(err)
	}
	if err := st.CreatePortalClient(ctx, c, "first"); err == nil {
		t.Fatal("replayed create")
	}
}

func TestPortalCannotChangeConfigClients(t *testing.T) {
	ctx, st, now := t.Context(), openTest(t), nowUTC()
	c := &OAuthClient{ClientID: "cli", CreatedAt: now}
	if err := st.UpsertOAuthClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := st.CreatePortalClient(ctx, c, "second"); err == nil {
		t.Fatal("replaced a config client")
	}
	if err := st.EditPortalClient(ctx, c); err == nil {
		t.Fatal("edited a config client")
	}
	if err := st.DeletePortalClient(ctx, c.ClientID, "", now); err == nil {
		t.Fatal("deleted a config client")
	}
}

func TestPortalClientRevokesAllGrants(t *testing.T) {
	ctx, st, now := t.Context(), openTest(t), nowUTC()
	c := &OAuthClient{ClientID: "test", CreatedAt: now}
	if err := st.CreatePortalClient(ctx, c, "new"); err != nil {
		t.Fatal(err)
	}
	got, err := st.OAuthClientByID(ctx, c.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{testKeyID, otherKeyID} {
		k := newTestKey(id, "hash_"+id, now)
		k.Kind = KeyKindOAuth
		if err := st.CreateOAuthKey(ctx, k, got); err != nil {
			t.Fatal(err)
		}
	}
	token := &AccessToken{TokenHash: "token", KeyID: testKeyID, ClientID: c.ClientID,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := st.ExchangeOAuthCode(ctx, token, got.PortalRevision); err != nil {
		t.Fatal(err)
	}
	sess := &Session{KeyID: testKeyID, Scope: AllServers(), Origin: OriginApprove, CreatedAt: now,
		ExpiresAt: now.Add(time.Minute)}
	if err := st.GrantSession(ctx, sess, Grant{}); err != nil {
		t.Fatal(err)
	}
	pending := newTestChallenge("c", "h", "t", now, now.Add(time.Minute))
	pending.KeyID = otherKeyID
	if err := st.CreateChallenge(ctx, pending); err != nil {
		t.Fatal(err)
	}
	if err := st.DeletePortalClient(ctx, got.ClientID, got.PortalRevision, now); err != nil {
		t.Fatal(err)
	}
	assertClientRevoked(t, st, token, now)
}

func assertClientRevoked(t *testing.T, st *Store, token *AccessToken, now time.Time) {
	t.Helper()
	ctx := t.Context()
	for _, id := range []string{testKeyID, otherKeyID} {
		if key, err := st.KeyByID(ctx, id); err != nil || !key.Revoked() {
			t.Fatalf("live key %s: %v", id, err)
		}
	}
	if _, err := st.AccessTokenByHash(ctx, token.TokenHash, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("live token: %v", err)
	}
	if _, err := st.SessionFor(ctx, testKeyID, Scope{}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("live session: %v", err)
	}
	if statusOfChallenge(t, st, "c") != ChallengeSuperseded {
		t.Fatal("request still open")
	}
}

func TestPortalClientEditKeepsTokensButRejectsOldCodes(t *testing.T) {
	ctx, st, now := t.Context(), openTest(t), nowUTC()
	c := &OAuthClient{ClientID: "cli", CreatedAt: now}
	if err := st.CreatePortalClient(ctx, c, "new"); err != nil {
		t.Fatal(err)
	}
	registered, err := st.OAuthClientByID(ctx, c.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	k := newTestKey(testKeyID, "hash", now)
	k.Kind = KeyKindOAuth
	if err := st.CreateOAuthKey(ctx, k, registered); err != nil {
		t.Fatal(err)
	}
	tok := &AccessToken{TokenHash: "live", KeyID: k.ID, ClientID: registered.ClientID,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := st.ExchangeOAuthCode(ctx, tok, registered.PortalRevision); err != nil {
		t.Fatal(err)
	}
	registered.Name = "changed"
	if err := st.EditPortalClient(ctx, registered); err != nil {
		t.Fatal(err)
	}
	tok.TokenHash = "later"
	if err := st.ExchangeOAuthCode(ctx, tok, registered.PortalRevision); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old code: %v", err)
	}
	k.ID, k.SecretHash = otherKeyID, "other hash"
	if err := st.CreateOAuthKey(ctx, k, registered); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old consent: %v", err)
	}
	if _, err := st.KeyByID(ctx, k.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("orphaned key: %v", err)
	}
	if _, err := st.AccessTokenByHash(ctx, "live", now); err != nil {
		t.Fatal(err)
	}
}
