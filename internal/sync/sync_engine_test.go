package sync

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"noor/internal/database"
	"noor/internal/events"
	"noor/internal/identity"
)

func TestApplyEventAuthorizationAndIdempotency(t *testing.T) {
	db, err := database.Open(":memory:", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	eng := NewEngine(db, masterKey)

	aliceDev, _ := identity.Generate()
	ctx := context.Background()

	ev1 := &events.Event{
		EventID:         "ev-1",
		ConversationID:  "conv-1",
		AuthorID:        "NOOR-alice",
		DeviceID:        "DEV-alice-1",
		DeviceSeq:       1,
		LamportTS:       1,
		WallTS:          time.Now().Unix(),
		Type:            events.TypeMessageCreated,
		ProtocolVersion: 1,
	}
	_ = ev1.Sign(aliceDev.SigningPrivate)

	applied, err := eng.ApplyEvent(ctx, ev1, []byte("hello world"))
	if err != nil || !applied {
		t.Fatalf("apply ev1: applied=%v err=%v", applied, err)
	}
	// Duplicate must be idempotent
	applied, err = eng.ApplyEvent(ctx, ev1, []byte("hello world"))
	if err != nil || applied {
		t.Fatalf("duplicate should be skipped: applied=%v err=%v", applied, err)
	}

	// Unauthorized edit by Bob must fail
	bobDev, _ := identity.Generate()
	evilEdit := &events.Event{
		EventID:         "ev-2",
		ConversationID:  "conv-1",
		AuthorID:        "NOOR-bob",
		DeviceID:        "DEV-bob-1",
		DeviceSeq:       1,
		LamportTS:       2,
		WallTS:          time.Now().Unix(),
		Type:            events.TypeMessageEdited,
		TargetEventID:   "ev-1",
		ProtocolVersion: 1,
	}
	_ = evilEdit.Sign(bobDev.SigningPrivate)
	if _, err := eng.ApplyEvent(ctx, evilEdit, []byte("hacked")); err == nil {
		t.Fatal("expected unauthorized edit to fail")
	}
}
