package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Session origins.
const (
	OriginOTP     = "otp"
	OriginApprove = "approve"
)

// ErrNoScope means that a session was asked for without saying for what.
var ErrNoScope = errors.New("store: a session needs one server or all servers")

// ErrOtherServer means that the key waits for a decision about another server.
var ErrOtherServer = errors.New("store: a request for another server is pending")

// Scope is what a session of a key covers: all its servers, which is an explicit
// choice, or exactly one. Provider identifies the server and the linked account
// there (upstream.ProviderOf), Server is its name. The zero value covers nothing.
type Scope struct {
	AllServers       bool
	Server, Provider string
}

// AllServers is the scope of a session for the whole key.
func AllServers() Scope { return Scope{AllServers: true} }

func (s Scope) valid() bool {
	isServer := s.Server != "" && s.Provider != ""
	return s.AllServers && s.Server == "" && s.Provider == "" || !s.AllServers && isServer
}

// Session is an authorization window of a key.
type Session struct {
	KeyID string
	Scope
	CreatedAt time.Time
	ExpiresAt time.Time
	Origin    string
}

const sessionColumns = `s.key_id, s.all_servers, s.server, s.provider, s.created_at, s.expires_at, s.origin`

func scanSession(scan func(...any) error) (*Session, error) {
	var sess Session
	var created, expires string
	if err := scan(&sess.KeyID, &sess.AllServers, &sess.Server, &sess.Provider, &created, &expires,
		&sess.Origin); err != nil {
		return nil, err
	}
	var err error
	if sess.CreatedAt, err = ParseTime(created); err != nil {
		return nil, fmt.Errorf("store: decode session created_at: %w", err)
	}
	if sess.ExpiresAt, err = ParseTime(expires); err != nil {
		return nil, fmt.Errorf("store: decode session expires_at: %w", err)
	}
	return &sess, nil
}

// SessionFor returns a live session of the key that covers this server: the one
// for all servers, or else the one for exactly this server and account while the
// key has the server. Without one it returns ErrNotFound.
func (s *Store) SessionFor(ctx context.Context, keyID string, server Scope, now time.Time) (*Session, error) {
	return sessionFor(ctx, s.db, keyID, server, now)
}

func sessionFor(ctx context.Context, q rowQuerier, keyID string, server Scope, now time.Time) (*Session, error) {
	for _, where := range []string{
		`s.all_servers = 1 AND ?2 = ?2 AND ?3 = ?3`,
		`s.all_servers = 0 AND s.provider = ?2 AND s.server = ?3
    AND EXISTS (SELECT 1 FROM json_each(k.upstreams) WHERE value = s.server)`,
	} {
		sess, err := scanSession(q.QueryRowContext(ctx, `SELECT `+sessionColumns+` FROM sessions s
JOIN keys k ON k.id = s.key_id WHERE s.key_id = ?1 AND `+where, keyID, server.Provider, server.Server).Scan)
		if isNoRows(err) || err == nil && !now.Before(sess.ExpiresAt) {
			continue
		}
		return sess, err
	}
	return nil, ErrNotFound
}

// SessionsOfUser returns the live sessions of each key of the user by key ID: the
// one for all servers first, then by server name.
func (s *Store) SessionsOfUser(ctx context.Context, userID string, now time.Time) (map[string][]Session, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sessionColumns+` FROM sessions s
JOIN keys k ON k.id = s.key_id WHERE k.user_id = ? ORDER BY s.all_servers DESC, s.server, s.created_at`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]Session{}
	for rows.Next() {
		sess, err := scanSession(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan session: %w", err)
		}
		if now.Before(sess.ExpiresAt) {
			out[sess.KeyID] = append(out[sess.KeyID], *sess)
		}
	}
	return out, rows.Err()
}

var errInsteadOfItself = errors.New("store: a session for all servers cannot replace itself")

// Grant says how a session starts. ChallengeID is the challenge of the same key
// that earned it, empty if the owner authorizes the key ahead of a call.
// MaxAttempts is set for a right code: it uses an attempt of the challenge.
// Instead ends the session for all servers in favor of a narrower one.
type Grant struct {
	ChallengeID string
	MaxAttempts int
	Instead     bool
}

// GrantSession creates or renews the session of a key for its scope, in one
// transaction. Sessions for other servers stay. A challenge of the grant becomes
// approved, or the call returns ErrNotPending and grants nothing; while the key
// must wait after wrong codes, a code returns a WaitError. A pending challenge
// that the session makes pointless is superseded. A revoked or unknown key, or
// one that does not have the server, returns ErrNotFound.
func (s *Store) GrantSession(ctx context.Context, sess *Session, g Grant) error {
	if !sess.valid() {
		return ErrNoScope
	}
	if g.Instead && sess.AllServers {
		return errInsteadOfItself
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin grant session: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := claimChallenge(ctx, tx, sess, g); err != nil {
		return err
	}
	if err := saveSession(ctx, tx, sess, g.Instead); err != nil {
		return err
	}
	if err := supersedePending(ctx, tx, sess.KeyID, sess.Scope, sess.CreatedAt); err != nil {
		return err
	}
	if err := forgetWaits(ctx, tx, sess.KeyID); err != nil {
		return err
	}
	return tx.Commit()
}

func claimChallenge(ctx context.Context, tx *sql.Tx, sess *Session, g Grant) error {
	if g.ChallengeID == "" {
		return nil
	}
	if g.MaxAttempts > 0 {
		if _, err := codeWait(ctx, tx, sess.KeyID, sess.CreatedAt); err != nil {
			return err
		}
		if _, err := useAttempt(ctx, tx, g.ChallengeID, g.MaxAttempts); err != nil {
			return err
		}
	}
	return approveChallenge(ctx, tx, g.ChallengeID, sess.KeyID)
}

func saveSession(ctx context.Context, tx *sql.Tx, sess *Session, instead bool) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE key_id = ? AND (expires_at < ? OR ? AND all_servers = 1)`,
		sess.KeyID, secondText(sess.CreatedAt), instead); err != nil {
		return fmt.Errorf("store: clear sessions: %w", err)
	}
	res, err := tx.ExecContext(ctx, `
INSERT INTO sessions (key_id, all_servers, server, provider, created_at, expires_at, origin)
SELECT id, ?1, ?2, ?3, ?4, ?5, ?6 FROM keys WHERE id = ?7 AND revoked_at IS NULL
    AND (?1 = 1 OR EXISTS (SELECT 1 FROM json_each(upstreams) WHERE value = ?2))
ON CONFLICT (key_id, provider) DO UPDATE SET server = excluded.server, created_at = excluded.created_at,
    expires_at = excluded.expires_at, origin = excluded.origin`,
		sess.AllServers, sess.Server, sess.Provider, FormatTime(sess.CreatedAt), FormatTime(sess.ExpiresAt), sess.Origin,
		sess.KeyID)
	if err != nil {
		return fmt.Errorf("store: grant session: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("store: grant session: %w", err)
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// EndSession ends the session of a key for exactly this scope, if there is one.
// The others stay, also when the one for all servers ends.
func (s *Store) EndSession(ctx context.Context, keyID string, scope Scope) error {
	if !scope.valid() {
		return ErrNoScope
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions
WHERE key_id = ? AND all_servers = ? AND provider = ? AND server = ?`,
		keyID, scope.AllServers, scope.Provider, scope.Server); err != nil {
		return fmt.Errorf("store: end session: %w", err)
	}
	return nil
}

// EndSessions ends every session of a key and supersedes its pending challenge in
// the same transaction.
func (s *Store) EndSessions(ctx context.Context, keyID string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin end sessions: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := endSessions(ctx, tx, keyID, now); err != nil {
		return err
	}
	return tx.Commit()
}

func endSessions(ctx context.Context, tx *sql.Tx, keyID string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE key_id = ?`, keyID); err != nil {
		return fmt.Errorf("store: end sessions: %w", err)
	}
	return supersedePending(ctx, tx, keyID, AllServers(), now)
}
