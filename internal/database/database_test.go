package database

import (
	"context"
	"path/filepath"
	"testing"
)

func TestMigrate(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "db.sqlite"), 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"users", "sessions", "devices", "local_profile", "contacts", "conversations", "messages", "local_files", "local_devices", "app_settings"} {
		var n int
		if err = d.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&n); err != nil || n != 1 {
			t.Fatalf("schema table %s missing: %d %v", table, n, err)
		}
	}
	// Re-running migrations must remain safe and idempotent.
	if err = d.Migrate(context.Background()); err != nil {
		t.Fatalf("second migration: %v", err)
	}
}
