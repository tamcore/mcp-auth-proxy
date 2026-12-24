package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const userColumns = `id, username, password_hash, admin, disabled, created_at, sessions_since`

// User is one login of the multi-user instance. PasswordHash is empty until the
// user sets a password via invite link. Admin is toggled only in the config.
type User struct {
	ID           string
	Username     string
	PasswordHash string
	Admin        bool
	Disabled     bool
	CreatedAt    time.Time
	// SessionsSince rejects web sessions issued before it.
	SessionsSince *time.Time
}

// HashPassword bcrypt-hashes a plaintext password.
func HashPassword(pw string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("store: hash password: %w", err)
	}
	return string(h), nil
}

// CheckPassword verifies a plaintext password against the stored hash. An empty
// hash (password not set yet) never matches.
func CheckPassword(hash, pw string) bool {
	if hash == "" {
		// Same bcrypt cost for unknown users, so timing does not reveal usernames.
		_ = bcrypt.CompareHashAndPassword([]byte(noUserHash), []byte(pw))
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

const noUserHash = "$2a$10$pxZOwl1JSFsfog0AXY2.C.ESdBCMkq1gRVH.MoLgv3UwIRTeJqh7O"

// CreateUser inserts a user.
func (s *Store) CreateUser(ctx context.Context, u *User) error {
	admin, disabled := 0, 0
	if u.Admin {
		admin = 1
	}
	if u.Disabled {
		disabled = 1
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO users (id, username, password_hash, admin, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.PasswordHash, admin, disabled, FormatTime(u.CreatedAt))
	if err != nil {
		return fmt.Errorf("store: create user: %w", err)
	}
	return nil
}

// SetUserPassword sets a user's password hash and, in the same write, logs
// out every web session issued before sessionsSince.
func (s *Store) SetUserPassword(ctx context.Context, userID, hash string, sessionsSince time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash = ?, sessions_since = ? WHERE id = ?`,
		hash, FormatTime(sessionsSince), userID)
	if err != nil {
		return fmt.Errorf("store: set password: %w", err)
	}
	return nil
}

// SetUserDisabled temporarily disables or re-enables a user. Each change ends
// the user's web and key sessions and pending challenges, so nothing from
// before, or from the time while the user was disabled, works again.
// It never disables the last enabled admin: the check and the update are one
// statement, so two admins disabling each other at once cannot both succeed.
func (s *Store) SetUserDisabled(ctx context.Context, userID string, disabled bool, now time.Time) error {
	if _, err := s.UserByID(ctx, userID); err != nil {
		return err
	}
	q := `UPDATE users SET disabled = 0, sessions_since = ?2 WHERE id = ?1 AND disabled = 1`
	if disabled {
		q = `UPDATE users SET disabled = 1, sessions_since = ?2 WHERE id = ?1 AND (admin = 0 OR
			(SELECT COUNT(*) FROM users WHERE admin = 1 AND disabled = 0 AND id != ?1) > 0)`
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin set disabled: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	cutoff := time.Unix(now.Unix()+1, 0).UTC() // web sessions carry whole seconds
	res, err := tx.ExecContext(ctx, q, userID, FormatTime(cutoff))
	if err != nil {
		return fmt.Errorf("store: set disabled: %w", err)
	}
	n, err := res.RowsAffected()
	switch {
	case err != nil:
		return fmt.Errorf("store: set disabled: %w", err)
	case n == 0 && disabled:
		return ErrLastAdmin
	case n == 0: // already enabled
		return nil
	}
	if err := endKeySessions(ctx, tx, userID, now); err != nil {
		return err
	}
	return tx.Commit()
}

// endKeySessions ends the sessions and pending challenges of all keys of a user.
func endKeySessions(ctx context.Context, tx *sql.Tx, userID string, now time.Time) error {
	const keys = `SELECT id FROM keys WHERE user_id = ?1`
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE key_id IN (`+keys+`)`, userID); err != nil {
		return fmt.Errorf("store: end key sessions: %w", err)
	}
	return retirePending(ctx, tx, keys, userID, now)
}

func scanUser(sc scanner) (*User, error) {
	var u User
	var created string
	var admin, disabled int
	var since any
	if err := sc.Scan(&u.ID, &u.Username, &u.PasswordHash, &admin, &disabled, &created, &since); err != nil {
		if isNoRows(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var perr error
	if u.CreatedAt, perr = ParseTime(created); perr != nil {
		return nil, fmt.Errorf("store: decode user created_at: %w", perr)
	}
	u.Admin = admin == 1
	u.Disabled = disabled == 1
	if u.SessionsSince, perr = optionalTime(since); perr != nil {
		return nil, perr
	}
	return &u, nil
}

// SetSessionsSince logs out every web session of the user issued before t.
func (s *Store) SetSessionsSince(ctx context.Context, userID string, t time.Time) error {
	q := `UPDATE users SET sessions_since = ? WHERE id = ?`
	if _, err := s.db.ExecContext(ctx, q, FormatTime(t), userID); err != nil {
		return fmt.Errorf("store: set sessions_since: %w", err)
	}
	return nil
}

// UserByName resolves a user by username.
func (s *Store) UserByName(ctx context.Context, name string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userColumns+` FROM users WHERE username = ?`, name))
}

// UserByID resolves a user by id.
func (s *Store) UserByID(ctx context.Context, id string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userColumns+` FROM users WHERE id = ?`, id))
}

// ListUsers returns all users.
func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+userColumns+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// reconcileAdmins makes the stored admin role match the configured set in one
// statement, for every account: also for those no longer configured. The
// disabled flag and all history stay as they are.
func (s *Store) reconcileAdmins(ctx context.Context, admins []string) error {
	names, err := json.Marshal(append([]string{}, admins...))
	if err != nil {
		return fmt.Errorf("store: marshal admins: %w", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE users SET admin = username IN (SELECT value FROM json_each(?))`, string(names)); err != nil {
		return fmt.Errorf("store: reconcile admins: %w", err)
	}
	return nil
}

// EnsureConfigUsers makes sure every configured username exists and that the
// admin role matches the admins list. Missing users are created without a
// password; every configured user without one gets a new single-use invite. It
// returns username -> invite token so the caller can hand over the link once.
func (s *Store) EnsureConfigUsers(ctx context.Context, usernames, admins []string,
	now time.Time) (map[string]string, error) {
	if err := s.reconcileAdmins(ctx, admins); err != nil {
		return nil, err
	}
	invites := map[string]string{}
	for _, name := range usernames {
		u, err := s.UserByName(ctx, name)
		if errors.Is(err, ErrNotFound) {
			u, err = s.createConfigUser(ctx, name, slices.Contains(admins, name), now)
		}
		if err != nil {
			return nil, err
		}
		if u.PasswordHash != "" {
			continue
		}
		// Re-minted on every start, so the bootstrap link stays visible in the
		// logs until used.
		token, err := s.CreateInvite(ctx, u.ID, now)
		if err != nil {
			return nil, err
		}
		invites[name] = token
	}
	return invites, nil
}

func (s *Store) createConfigUser(ctx context.Context, name string, admin bool, now time.Time) (*User, error) {
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	u := &User{ID: "u_" + hex.EncodeToString(id), Username: name, Admin: admin, CreatedAt: now}
	if err := s.CreateUser(ctx, u); err != nil {
		return nil, err
	}
	return u, nil
}

// inviteTTL is how long an invite link stays valid.
const inviteTTL = 7 * 24 * time.Hour

// Invite is a single-use password-set link.
type Invite struct {
	TokenHash string
	UserID    string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    *time.Time
}

// CreateInvite mints an invite token for a user, revokes the user's older
// unused invites, and returns the plaintext token (stored only as a hash).
func (s *Store) CreateInvite(ctx context.Context, userID string, now time.Time) (string, error) {
	return s.createInvite(ctx, "", userID, now)
}

// CreateInviteOnce is CreateInvite for one form submission. A repeated
// submission changes nothing and returns an empty token.
func (s *Store) CreateInviteOnce(ctx context.Context, submission, userID string, now time.Time) (string, error) {
	return s.createInvite(ctx, submission, userID, now)
}

func (s *Store) createInvite(ctx context.Context, submission, userID string, now time.Time) (string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	if submission != "" {
		if isNew, err := useSubmission(ctx, tx, submission, now); err != nil || !isNew {
			return "", err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM invites WHERE user_id = ? AND used_at IS NULL`, userID); err != nil {
		return "", fmt.Errorf("store: revoke old invites: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO invites (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		HashSecret(token), userID, FormatTime(now), FormatTime(now.Add(inviteTTL)))
	if err != nil {
		return "", fmt.Errorf("store: create invite: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

// InviteUser returns the user of an invite that can still be used, or
// ErrNotFound. It does not consume the invite.
func (s *Store) InviteUser(ctx context.Context, token string, now time.Time) (*User, error) {
	var userID, expires string
	err := scanOne(ctx, s, `SELECT user_id, expires_at FROM invites WHERE token_hash = ? AND used_at IS NULL`,
		[]any{HashSecret(token)}, &userID, &expires)
	if err != nil {
		return nil, err
	}
	if exp, err := ParseTime(expires); err != nil || !now.Before(exp) {
		return nil, ErrNotFound
	}
	return s.UserByID(ctx, userID)
}

// ConsumeInvite atomically marks the token used, sets the user's password
// hash, and returns the user, or ErrNotFound for unknown/expired/used tokens.
func (s *Store) ConsumeInvite(ctx context.Context, token, passwordHash string,
	now, sessionsSince time.Time) (*User, error) {
	hash := HashSecret(token)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var userID string
	var expires, used any
	err = tx.QueryRowContext(ctx,
		`SELECT user_id, expires_at, used_at FROM invites WHERE token_hash = ?`,
		hash).
		Scan(&userID, &expires, &used)
	if err != nil {
		if isNoRows(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if used != nil {
		return nil, ErrNotFound
	}
	exp, perr := ParseTime(expires.(string))
	if perr != nil || !now.Before(exp) {
		return nil, ErrNotFound
	}
	q := `UPDATE invites SET used_at = ? WHERE token_hash = ?`
	if _, err := tx.ExecContext(ctx, q, FormatTime(now), hash); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, sessions_since = ? WHERE id = ?`,
		passwordHash, FormatTime(sessionsSince), userID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.UserByID(ctx, userID)
}
