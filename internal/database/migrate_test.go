package database

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func openTemp(t *testing.T) *DB {
	t.Helper()
	d, err := Open(filepath.Join(t.TempDir(), "m.sqlite"), 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestMigrateRecordsVersion(t *testing.T) {
	d := openTemp(t)
	ctx := context.Background()
	if err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if v, err := d.SchemaVersion(ctx); err != nil || v < 1 {
		t.Fatalf("schema version = %d, %v", v, err)
	}
}

func TestMigrateLegacyDatabaseWithoutHistory(t *testing.T) {
	d := openTemp(t)
	ctx := context.Background()
	// Simulate a v0.2.x database created by the old inline schema.
	if _, err := d.Exec(`CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO app_settings VALUES('k','v');`); err != nil {
		t.Fatal(err)
	}
	if err := d.Migrate(ctx); err != nil {
		t.Fatalf("upgrade legacy db: %v", err)
	}
	var v string
	if err := d.QueryRow(`SELECT value FROM app_settings WHERE key='k'`).Scan(&v); err != nil || v != "v" {
		t.Fatalf("legacy data lost: %q %v", v, err)
	}
}

func TestMigrateDetectsModifiedMigration(t *testing.T) {
	d := openTemp(t)
	ctx := context.Background()
	fsA := fstest.MapFS{"001_a.sql": {Data: []byte("CREATE TABLE a(id INTEGER);")}}
	if err := d.migrateFS(ctx, fsA); err != nil {
		t.Fatal(err)
	}
	fsB := fstest.MapFS{"001_a.sql": {Data: []byte("CREATE TABLE a(id INTEGER, x TEXT);")}}
	if err := d.migrateFS(ctx, fsB); err == nil || !strings.Contains(err.Error(), "modified") {
		t.Fatalf("expected modified-migration error, got %v", err)
	}
}

func TestMigrateRollsBackFailedMigration(t *testing.T) {
	d := openTemp(t)
	ctx := context.Background()
	bad := fstest.MapFS{"001_bad.sql": {Data: []byte("CREATE TABLE t(id INTEGER); THIS IS NOT SQL;")}}
	if err := d.migrateFS(ctx, bad); err == nil {
		t.Fatal("expected failure")
	}
	var n int
	d.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name='t'`).Scan(&n)
	if n != 0 {
		t.Fatal("failed migration left a partial table behind")
	}
	if v, _ := d.SchemaVersion(ctx); v != 0 {
		t.Fatalf("version recorded for failed migration: %d", v)
	}
}

func TestMigrateRejectsGapsAndNewerDatabase(t *testing.T) {
	d := openTemp(t)
	ctx := context.Background()
	gap := fstest.MapFS{"002_x.sql": {Data: []byte("SELECT 1;")}}
	if err := d.migrateFS(ctx, gap); err == nil {
		t.Fatal("expected gap error")
	}
	two := fstest.MapFS{"001_a.sql": {Data: []byte("SELECT 1;")}, "002_b.sql": {Data: []byte("SELECT 1;")}}
	if err := d.migrateFS(ctx, two); err != nil {
		t.Fatal(err)
	}
	one := fstest.MapFS{"001_a.sql": {Data: []byte("SELECT 1;")}}
	if err := d.migrateFS(ctx, one); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("expected newer-database error, got %v", err)
	}
}
