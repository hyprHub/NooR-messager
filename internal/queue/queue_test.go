package queue

import (
	"context"
	"testing"
	"time"

	"noor/internal/config"
	"noor/internal/database"
)

func setupQueueDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.Open(":memory:", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestOutboxRetryAndInboxDedup(t *testing.T) {
	db := setupQueueDB(t)
	cfg := config.Defaults().Queue
	cfg.MaxRetries = 2
	mgr := NewManager(db, cfg)
	ctx := context.Background()

	if err := mgr.EnqueueOutbox(ctx, "m1", "c1", "NOOR-bob", "", []byte("env")); err != nil {
		t.Fatal(err)
	}
	due, err := mgr.DueForRetry(ctx, 10)
	if err != nil || len(due) != 1 {
		t.Fatalf("got %d due, err=%v", len(due), err)
	}

	// Fail twice -> reaches MaxRetries -> permanently failed
	_ = mgr.RecordRetryFailure(ctx, "m1", "peer offline")
	_ = mgr.RecordRetryFailure(ctx, "m1", "peer offline")

	items, _ := mgr.ListOutbox(ctx, 10)
	if len(items) != 1 || items[0].Status != "failed" {
		t.Fatalf("expected failed status, got %+v", items)
	}

	// Inbox replay/duplicate check
	seen, err := mgr.CheckAndMarkInboxSeen(ctx, "in-1", "NOOR-alice", "DEV-1", time.Hour)
	if err != nil || seen {
		t.Fatalf("first check should not be seen: seen=%v err=%v", seen, err)
	}
	seen, err = mgr.CheckAndMarkInboxSeen(ctx, "in-1", "NOOR-alice", "DEV-1", time.Hour)
	if err != nil || !seen {
		t.Fatalf("second check must be seen: seen=%v err=%v", seen, err)
	}
}
