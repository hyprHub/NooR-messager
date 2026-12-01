package sync

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	_ "github.com/mattn/go-sqlite3"
	"noor/internal/database"
)

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := database.Open(filepath.Join(t.TempDir(), "o.sqlite"), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return db.DB
}

type fakeSender struct {
	sent []string
	fail error
}

func (f *fakeSender) Send(ctx context.Context, to string, pt []byte) (int, error) {
	if f.fail != nil {
		return 0, f.fail
	}
	f.sent = append(f.sent, to+":"+string(pt))
	return 1, nil
}
func (f *fakeSender) SendGroupText(ctx context.Context, gid, text string) (int, error) {
	if f.fail != nil {
		return 0, f.fail
	}
	f.sent = append(f.sent, "g:"+gid+":"+text)
	return 1, nil
}

func TestOutboxEnqueueFlush(t *testing.T) {
	db := openTestDB(t)
	o := &Outbox{DB: db}
	ctx := context.Background()
	if err := o.Enqueue(ctx, "m1", "NOOR-000002", "", []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := o.Enqueue(ctx, "m2", "NOOR-000003", "g1", []byte("hi group")); err != nil {
		t.Fatal(err)
	}
	items, err := o.List(ctx, 10)
	if err != nil || len(items) != 2 {
		t.Fatalf("list: %v %d", err, len(items))
	}
	fs := &fakeSender{}
	n, err := o.Flush(ctx, fs)
	if err != nil || n != 2 {
		t.Fatalf("flush: n=%d err=%v", n, err)
	}
	if len(fs.sent) != 2 {
		t.Fatalf("sent: %v", fs.sent)
	}
	items, _ = o.List(ctx, 10)
	if len(items) != 0 {
		t.Fatalf("expected empty after flush, got %d", len(items))
	}
}

func TestOutboxTransientStops(t *testing.T) {
	db := openTestDB(t)
	o := &Outbox{DB: db}
	ctx := context.Background()
	_ = o.Enqueue(ctx, "m1", "NOOR-000002", "", []byte("a"))
	fs := &fakeSender{fail: context.DeadlineExceeded}
	n, err := o.Flush(ctx, fs)
	if n != 0 || err == nil {
		t.Fatalf("expected stop on transient, n=%d err=%v", n, err)
	}
	items, _ := o.List(ctx, 10)
	if len(items) != 1 || items[0].Attempts != 1 {
		t.Fatalf("attempts: %+v", items)
	}
}
