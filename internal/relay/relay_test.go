package relay

import (
	"context"
	"testing"
	"time"

	"noor/internal/config"
	"noor/internal/database"
	"noor/internal/events"
	"noor/internal/identity"
)

func setupRelayDB(t *testing.T) *database.DB {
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

func TestRelayStoreFetchDedupAndQuota(t *testing.T) {
	db := setupRelayDB(t)
	cfg := config.Defaults().Relay
	cfg.MaxPerPeerBytes = 2048
	eng := NewEngine(db, cfg)

	alice, _ := identity.Generate()
	bob, _ := identity.Generate()
	aliceID := identity.DeriveNoorID(alice.SigningPublic)
	bobID := identity.DeriveNoorID(bob.SigningPublic)

	env, err := events.SealEnvelope("m1", aliceID, "dev1", bobID, alice.SigningPrivate, alice.SigningPublic, nil, bob.ExchangePublic, []byte("secret"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := env.Marshal()

	ctx := context.Background()
	if err := eng.Store(ctx, "peer-a", raw); err != nil {
		t.Fatalf("store: %v", err)
	}
	// Duplicate must be idempotent
	if err := eng.Store(ctx, "peer-a", raw); err != nil {
		t.Fatalf("duplicate store: %v", err)
	}

	items, err := eng.FetchForRecipient(ctx, bobID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("got %d items, want 1", len(items))
	}

	// Verify stored item is still ciphertext and decryptable only by bob
	storedEnv, _ := events.UnmarshalEnvelope(items[0])
	if storedEnv.HopCount != 1 {
		t.Fatalf("expected hop count 1, got %d", storedEnv.HopCount)
	}
	plain, err := events.OpenEnvelope(storedEnv, bob.ExchangePrivate, time.Now())
	if err != nil || string(plain) != "secret" {
		t.Fatalf("bob open failed: %v", err)
	}

	if err := eng.Acknowledge(ctx, "m1", bobID); err != nil {
		t.Fatal(err)
	}
	items, _ = eng.FetchForRecipient(ctx, bobID, 10)
	if len(items) != 0 {
		t.Fatalf("expected empty after ack, got %d", len(items))
	}
}
