package database

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

type DB struct{ *sql.DB }

func Open(path string, maxOpen, maxIdle int) (*DB, error) {
	if path == "" {
		return nil, fmt.Errorf("database path is empty")
	}
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
	}
	dsn := path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	raw, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// SQLite allows only one concurrent writer; a single pooled connection in WAL
	// mode guarantees PRAGMAs apply uniformly and prevents SQLITE_BUSY under
	// high concurrent goroutine bursts.
	raw.SetMaxOpenConns(1)
	raw.SetMaxIdleConns(1)
	raw.SetConnMaxLifetime(time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := raw.PingContext(ctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	// Explicitly enforce pragmas on connection for modernc.org/sqlite.
	for _, pragma := range []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA journal_mode = WAL",
		"PRAGMA busy_timeout = 5000",
		"PRAGMA synchronous = NORMAL",
	} {
		if _, err := raw.ExecContext(ctx, pragma); err != nil {
			raw.Close()
			return nil, fmt.Errorf("set %s: %w", pragma, err)
		}
	}
	return &DB{raw}, nil
}

// IntegrityCheck runs SQLite's PRAGMA integrity_check and returns an error if not "ok".
func (d *DB) IntegrityCheck(ctx context.Context) error {
	var res string
	if err := d.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&res); err != nil {
		return fmt.Errorf("integrity check: %w", err)
	}
	if res != "ok" {
		return fmt.Errorf("database integrity check failed: %s", res)
	}
	return nil
}

// BackupTo creates a consistent online snapshot using SQLite VACUUM INTO.
func (d *DB) BackupTo(ctx context.Context, destPath string) error {
	if destPath == "" {
		return fmt.Errorf("backup destination path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0700); err != nil {
		return fmt.Errorf("create backup dir: %w", err)
	}
	if _, err := d.ExecContext(ctx, "VACUUM INTO ?", destPath); err != nil {
		return fmt.Errorf("vacuum into: %w", err)
	}
	return nil
}
