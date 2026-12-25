package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/tamcore/mcp-auth-proxy/migrations"
)

// CheckDatabase reads the whole database at path and compares its schema with
// this build, without changing it. A missing file is fine: serve creates it.
func CheckDatabase(ctx context.Context, path string) error {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("store: check database: %w", err)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return fmt.Errorf("store: check database: %w", err)
	}
	defer func() { _ = db.Close() }()
	var result string
	if err := db.QueryRowContext(ctx, `PRAGMA quick_check(1)`).Scan(&result); err != nil {
		return fmt.Errorf("store: check database: %w", err)
	}
	if result != "ok" {
		return fmt.Errorf("store: the database is damaged: %s", result)
	}
	ms, err := LoadMigrations(migrations.FS())
	if err != nil {
		return err
	}
	applied, err := (&Store{db: db}).appliedMigrations(ctx)
	if err != nil {
		return err
	}
	if n := len(applied); n > 0 && applied[n-1].Version > len(ms) {
		return ErrTooNew
	}
	return matchApplied(applied, ms)
}
