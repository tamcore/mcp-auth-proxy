package store

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

const (
	twoServersKey = "k_two"
	hub, wiki     = "hub", "wiki"
)

func scopeOf(server string) Scope { return Scope{Server: server, Provider: "config:" + server} }

// seedTwoServers gives ann a key with the servers hub and wiki.
func seedTwoServers(t *testing.T, st *Store) {
	t.Helper()
	owner := annID
	if err := st.CreateUser(t.Context(), &User{ID: owner, Username: "ann", CreatedAt: nowUTC()}); err != nil {
		t.Fatal(err)
	}
	k := newTestKey(twoServersKey, twoServersKey, nowUTC())
	k.Upstreams, k.UserID = []string{hub, wiki}, &owner
	if err := st.CreateKey(t.Context(), k); err != nil {
		t.Fatal(err)
	}
}

func grant(t *testing.T, st *Store, scope Scope, now time.Time, ttl time.Duration, how Grant) {
	t.Helper()
	if err := st.GrantSession(t.Context(), &Session{KeyID: twoServersKey, Scope: scope, CreatedAt: now,
		ExpiresAt: now.Add(ttl), Origin: OriginApprove}, how); err != nil {
		t.Fatal(err)
	}
}

// wantCovered checks for which of the servers the key has a session at now.
func wantCovered(t *testing.T, st *Store, now time.Time, want ...string) {
	t.Helper()
	var got []string
	for _, server := range []string{hub, wiki} {
		_, err := st.SessionFor(t.Context(), twoServersKey, scopeOf(server), now)
		if err == nil {
			got = append(got, server)
		} else if !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("sessions cover %q, want %q", got, want)
	}
}

func TestSessionCoversOneServerOrAll(t *testing.T) {
	st, now := openTest(t), nowUTC()
	seedTwoServers(t, st)
	grant(t, st, scopeOf(hub), now, time.Hour, Grant{})
	wantCovered(t, st, now, hub)
	for _, near := range []Scope{{}, {Server: hub}, {Server: hub, Provider: "config:other"},
		{Server: wiki, Provider: "config:hub"}} {
		if _, err := st.SessionFor(t.Context(), twoServersKey, near, now); !errors.Is(err, ErrNotFound) {
			t.Errorf("%+v is covered: %v", near, err)
		}
	}
	if err := st.CreateKey(t.Context(), newTestKey("k_x", "x", now)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SessionFor(t.Context(), "k_x", scopeOf(hub), now); !errors.Is(err, ErrNotFound) {
		t.Errorf("another key is covered: %v", err)
	}
	grant(t, st, AllServers(), now, time.Minute, Grant{})
	wantCovered(t, st, now, hub, wiki)
	wantCovered(t, st, now.Add(time.Minute), hub) // each session has its own end
	for _, bad := range []Scope{{}, {Server: hub}, {Provider: "p"}, {AllServers: true, Server: hub, Provider: "p"}} {
		err := st.GrantSession(t.Context(), &Session{KeyID: twoServersKey, Scope: bad, CreatedAt: now,
			ExpiresAt: now.Add(time.Hour), Origin: OriginOTP}, Grant{})
		if !errors.Is(err, ErrNoScope) {
			t.Errorf("a session for %+v: %v", bad, err)
		}
	}
	err := st.GrantSession(t.Context(), &Session{KeyID: twoServersKey, Scope: scopeOf("else"), CreatedAt: now,
		ExpiresAt: now.Add(time.Hour), Origin: OriginOTP}, Grant{})
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("a session for a server that the key does not have: %v", err)
	}
}

func TestSessionsAreRenewedAndEndedOneByOne(t *testing.T) {
	st, now := openTest(t), nowUTC()
	seedTwoServers(t, st)
	grant(t, st, scopeOf(hub), now, time.Hour, Grant{})
	grant(t, st, scopeOf(wiki), now, 2*time.Hour, Grant{})
	grant(t, st, scopeOf(hub), now.Add(time.Minute), 3*time.Hour, Grant{})
	wantCovered(t, st, now.Add(150*time.Minute), hub)
	open, err := st.SessionsOfUser(t.Context(), annID, now)
	if err != nil || len(open[twoServersKey]) != 2 {
		t.Fatalf("sessions %+v, %v", open, err)
	}
	if err := st.EndSession(t.Context(), twoServersKey, scopeOf(wiki)); err != nil {
		t.Fatal(err)
	}
	wantCovered(t, st, now, hub)

	grant(t, st, AllServers(), now, time.Hour, Grant{})
	if err := st.EndSession(t.Context(), twoServersKey, AllServers()); err != nil {
		t.Fatal(err)
	}
	wantCovered(t, st, now, hub) // its own session is still there
	grant(t, st, AllServers(), now, time.Hour, Grant{})
	again := &Session{KeyID: twoServersKey, Scope: AllServers(), CreatedAt: now, ExpiresAt: now.Add(2 * time.Hour)}
	if err := st.GrantSession(t.Context(), again, Grant{Instead: true}); err == nil {
		t.Error("a session for all servers replaced itself")
	}
	if open, err = st.SessionsOfUser(t.Context(), annID, now); err != nil ||
		!open[twoServersKey][0].ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Errorf("the refused grant changed a session: %+v, %v", open, err)
	}
	grant(t, st, scopeOf(wiki), now, time.Hour, Grant{Instead: true})
	wantCovered(t, st, now, hub, wiki)
	if open, err = st.SessionsOfUser(t.Context(), annID, now); err != nil || open[twoServersKey][0].AllServers {
		t.Errorf("the session for all servers stayed: %+v, %v", open, err)
	}

	if err := st.UpdateKeyUpstreams(t.Context(), twoServersKey, annID, []string{wiki}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateKeyUpstreams(t.Context(), twoServersKey, annID, []string{hub, wiki}); err != nil {
		t.Fatal(err)
	}
	wantCovered(t, st, now, wiki) // the removal of hub ended its session
	if err := st.EndSessions(t.Context(), twoServersKey, now); err != nil {
		t.Fatal(err)
	}
	wantCovered(t, st, now)
}

func requestFor(id, server string, at time.Time) *Challenge {
	ch := newTestChallenge(id, "h", server+"__t", at, at.Add(3*time.Minute))
	ch.KeyID, ch.Server, ch.Provider = twoServersKey, server, scopeOf(server).Provider
	return ch
}

func TestRequestIsForOneServer(t *testing.T) {
	st, now := openTest(t), nowUTC()
	seedTwoServers(t, st)
	const recent = 30 * time.Second
	if _, err := st.OpenChallenge(t.Context(), requestFor("c_hub", hub, now), recent); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Duration{time.Second, time.Minute} { // also when a new one could go out
		open, err := st.OpenChallenge(t.Context(), requestFor("c_wiki", wiki, now.Add(at)), recent)
		if !errors.Is(err, ErrOtherServer) || open.ID != "c_hub" {
			t.Fatalf("after %v: %+v, %v", at, open, err)
		}
	}
	grant(t, st, scopeOf(wiki), now, time.Hour, Grant{}) // ahead of a call
	if got := statusOfChallenge(t, st, "c_hub"); got != ChallengePending {
		t.Errorf("the request for hub is %s", got)
	}
	_, err := st.OpenChallenge(t.Context(), requestFor("c_wiki", wiki, now), recent)
	if !errors.Is(err, ErrSessionLive) {
		t.Errorf("a request for wiki: %v", err)
	}
	grant(t, st, scopeOf(hub), now, time.Hour, Grant{ChallengeID: "c_hub"})
	if got := statusOfChallenge(t, st, "c_hub"); got != ChallengeApproved {
		t.Errorf("the approved request is %s", got)
	}
	if err := st.EndSession(t.Context(), twoServersKey, scopeOf(wiki)); err != nil {
		t.Fatal(err)
	}
	if ch, err := st.OpenChallenge(t.Context(), requestFor("c_next", wiki, now), recent); err != nil || ch.ID != "c_next" {
		t.Fatalf("the next request: %+v, %v", ch, err)
	}
	grant(t, st, AllServers(), now, time.Hour, Grant{})
	if got := statusOfChallenge(t, st, "c_next"); got != ChallengeSuperseded {
		t.Errorf("after a session for all servers, the request is %s", got)
	}
}

func TestMigrationKeepsSessionsAndEndsRequests(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.db")
	old, now := openBefore(t, path, "0022_server_sessions.sql"), nowUTC()
	seedTwoServers(t, old)
	end := now.Add(time.Hour)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO sessions (key_id, created_at, expires_at, origin) VALUES (?, ?, ?, 'otp')`,
			[]any{twoServersKey, FormatTime(now), FormatTime(end)}},
		{`INSERT INTO challenges (id, key_id, otp_hash, tool_name, status, attempts, created_at, expires_at, provider)
VALUES ('c_open', ?, 'h', 'hub__t', 'pending', 0, ?, ?, 'config:hub')`,
			[]any{twoServersKey, FormatTime(now), FormatTime(end)}},
	} {
		if _, err := old.db.ExecContext(t.Context(), q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	open, err := st.SessionsOfUser(t.Context(), annID, now)
	if s := open[twoServersKey]; err != nil || len(s) != 1 || !s[0].AllServers || !s[0].ExpiresAt.Equal(end) ||
		s[0].Origin != OriginOTP {
		t.Errorf("sessions after the migration: %+v, %v", open, err)
	}
	wantCovered(t, st, now, hub, wiki)
	if got := statusOfChallenge(t, st, "c_open"); got != ChallengeSuperseded {
		t.Errorf("a request that promised the whole key is %s", got)
	}
}

func TestKeyStateHasOneRowForManySessions(t *testing.T) {
	st, now := openTest(t), nowUTC()
	seedTwoServers(t, st)
	grant(t, st, scopeOf(hub), now, 2*time.Hour, Grant{})
	grant(t, st, scopeOf(wiki), now, time.Hour, Grant{})
	states, err := st.KeyStates(t.Context(), now)
	if err != nil || len(states) != 1 || !states[0].AuthorizedUntil.Equal(now.Add(2*time.Hour)) {
		t.Errorf("states %+v, %v", states, err)
	}
}
