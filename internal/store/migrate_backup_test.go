package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"
)

const mig1, mig2 = "0001_a.sql", "0002_b.sql"

func TestMigrateBacksUpAndReportsPendingMigrations(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "proxy.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	s := &Store{db: db, path: path}
	defer func() { _ = s.Close() }()
	v1 := fstest.MapFS{mig1: {Data: []byte("CREATE TABLE a (x TEXT) STRICT;")}}
	if err := s.Migrate(ctx, v1); err != nil {
		t.Fatal(err)
	}
	if got := s.MigrationsApplied(); len(got) != 1 || got[0] != "0001_a" {
		t.Fatalf("applied: %v", got)
	}
	if _, err := os.Stat(path + ".pre-v0001.bak"); !os.IsNotExist(err) {
		t.Fatal("a fresh database needs no backup")
	}
	v2 := fstest.MapFS{mig1: v1[mig1], mig2: {Data: []byte("CREATE TABLE b (y TEXT) STRICT;")}}
	if err := s.Migrate(ctx, v2); err != nil {
		t.Fatal(err)
	}
	if got := s.MigrationsApplied(); len(got) != 1 || got[0] != "0002_b" {
		t.Fatalf("applied: %v", got)
	}
	if s.MigrationBackup() != path+".pre-v0002.bak" {
		t.Fatalf("backup path: %q", s.MigrationBackup())
	}
	assertOwnerOnly(t, s.MigrationBackup())
	v3 := fstest.MapFS{mig1: v1[mig1], mig2: v2[mig2],
		"0003_c.sql": {Data: []byte("CREATE TABLE c (z TEXT) STRICT;")}}
	if err := os.WriteFile(path+".pre-v0003.bak", []byte("old snapshot"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(ctx, v3); err != nil {
		t.Fatalf("an existing file must not block startup: %v", err)
	}
	assertOwnerOnly(t, path+".pre-v0003.bak")
	assertSnapshotHolds(t, path+".pre-v0003.bak", 2)
	bak, err := sql.Open("sqlite", "file:"+path+".pre-v0002.bak?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bak.Close() }()
	var n int
	q := `SELECT COUNT(*) FROM sqlite_master WHERE name IN ('a', 'b')`
	if err := bak.QueryRowContext(ctx, q).Scan(&n); err != nil || n != 1 {
		t.Fatalf("backup must hold the pre-migration schema (only table a): n=%d err=%v", n, err)
	}
}

func assertOwnerOnly(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("%s: mode %o, want 600 (it holds tokens)", filepath.Base(path), mode)
	}
}

// assertSnapshotHolds checks that a backup is a database at schema version v.
func assertSnapshotHolds(t *testing.T, path string, v int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var got int
	err = db.QueryRowContext(context.Background(), `SELECT MAX(version) FROM schema_migrations`).Scan(&got)
	if err != nil || got != v {
		t.Fatalf("%s must be a snapshot at version %d, got %d (%v)", filepath.Base(path), v, got, err)
	}
}

func TestMigrateRefusesAnEditedAppliedMigration(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "proxy.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	s := &Store{db: db, path: path}
	defer func() { _ = s.Close() }()
	if err := s.Migrate(ctx, fstest.MapFS{mig1: {Data: []byte("CREATE TABLE a (x TEXT) STRICT;")}}); err != nil {
		t.Fatal(err)
	}
	edited := fstest.MapFS{mig1: {Data: []byte("CREATE TABLE a (x TEXT, y TEXT) STRICT;")}}
	if err := s.Migrate(ctx, edited); err == nil {
		t.Fatal("a shipped migration that differs from the applied one must stop the start")
	}
}

// openAt opens the database at path without migrations.
func openAt(t *testing.T, path string) *Store {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	s := &Store{db: db, path: path}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func rowsIn(t *testing.T, path string) (names []string) {
	t.Helper()
	rows, err := openAt(t, path).db.QueryContext(t.Context(), `SELECT x FROM a ORDER BY x`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var x string
		if err := rows.Scan(&x); err != nil {
			t.Fatal(err)
		}
		names = append(names, x)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return names
}

func addRow(t *testing.T, s *Store, x string) {
	t.Helper()
	if _, err := s.db.ExecContext(t.Context(), `INSERT INTO a (x) VALUES (?)`, x); err != nil {
		t.Fatal(err)
	}
}

func TestSecondUpgradeSnapshotsTheCurrentData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.db")
	v1 := fstest.MapFS{mig1: {Data: []byte("CREATE TABLE a (x TEXT) STRICT;")}}
	v2 := fstest.MapFS{mig1: v1[mig1], mig2: {Data: []byte("CREATE TABLE b (y TEXT) STRICT;")}}
	s := openAt(t, path)
	if err := s.Migrate(t.Context(), v1); err != nil {
		t.Fatal(err)
	}
	addRow(t, s, "1 before the upgrade")
	if err := s.Migrate(t.Context(), v2); err != nil {
		t.Fatal(err)
	}
	snapshot := s.MigrationBackup()
	addRow(t, s, "2 lost by the return")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	old, err := os.ReadFile(snapshot) // the documented return to the old version
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	s = openAt(t, path)
	if err := s.Migrate(t.Context(), v1); err != nil {
		t.Fatal(err)
	}
	addRow(t, s, "3 after the return")
	if err := s.Migrate(t.Context(), v2); err != nil {
		t.Fatal(err)
	}
	if s.MigrationBackup() != snapshot {
		t.Fatalf("snapshot at %s, want %s", s.MigrationBackup(), snapshot)
	}
	if got := rowsIn(t, snapshot); !slices.Equal(got, []string{"1 before the upgrade", "3 after the return"}) {
		t.Errorf("the new snapshot has %q", got)
	}
	assertOwnerOnly(t, snapshot)
	if _, err := os.Stat(snapshot + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("a temporary file is left: %v", err)
	}
}

func TestFailedMigrationKeepsAUsableSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.db")
	v1 := fstest.MapFS{mig1: {Data: []byte("CREATE TABLE a (x TEXT) STRICT;")}}
	broken := fstest.MapFS{mig1: v1[mig1], mig2: {Data: []byte("CREATE TABLE b (y TEXT) STRICT; no sql;")}}
	fixed := fstest.MapFS{mig1: v1[mig1], mig2: {Data: []byte("CREATE TABLE b (y TEXT) STRICT;")}}
	s := openAt(t, path)
	if err := s.Migrate(t.Context(), v1); err != nil {
		t.Fatal(err)
	}
	addRow(t, s, "kept")
	for range 2 { // the start is tried again
		if err := s.Migrate(t.Context(), broken); err == nil {
			t.Fatal("the broken migration succeeded")
		}
		assertSnapshotHolds(t, s.MigrationBackup(), 1)
		if got := rowsIn(t, s.MigrationBackup()); !slices.Equal(got, []string{"kept"}) {
			t.Errorf("the snapshot has %q", got)
		}
	}
	if err := s.Migrate(t.Context(), fixed); err != nil {
		t.Fatal(err)
	}
	if got := rowsIn(t, path); !slices.Equal(got, []string{"kept"}) {
		t.Errorf("the database has %q", got)
	}
}
