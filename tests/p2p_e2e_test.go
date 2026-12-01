package tests

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"noor/internal/config"
	"noor/internal/events"
	"noor/internal/node"
)

func localTestConfig() *config.Config {
	c := config.Defaults()
	c.Network.ListenAddrs = []string{"/ip4/127.0.0.1/tcp/0"}
	c.Network.EnableMDNS = false
	c.Network.EnableDHT = false
	c.Security.UseOSKeystore = false
	return c
}

func TestOfflineOutboxSurvivesRestartAndMultiRelayDedup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dirA := t.TempDir()
	dirB := t.TempDir()
	dirR1 := t.TempDir()
	dirR2 := t.TempDir()

	alice, err := node.Open(ctx, dirA, localTestConfig(), "pass-a-123")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := node.Open(ctx, dirB, localTestConfig(), "pass-b-123")
	if err != nil {
		t.Fatal(err)
	}
	aliceID, _, _, _ := alice.PublicIdentityBundle()
	bobID, _, bobSign, bobExch := bob.PublicIdentityBundle()
	_ = bob.Close() // Bob offline

	if err := alice.AddContact(ctx, bobID, "Bob", "", bobSign, bobExch); err != nil {
		t.Fatal(err)
	}
	if err := alice.CreateConversation(ctx, "conv-1", "direct", "Bob", []string{bobID}); err != nil {
		t.Fatal(err)
	}

	// Scenario C & H: All offline -> outbox retains 'queued', never falsely 'delivered'
	msgID, err := alice.SendMessage(ctx, "conv-1", bobID, "persisted-offline")
	if err != nil {
		t.Fatal(err)
	}
	outbox, _ := alice.ListOutbox(ctx, 10)
	if len(outbox) != 1 || outbox[0].MessageID != msgID || outbox[0].Status != "queued" {
		t.Fatalf("expected queued outbox item, got %+v", outbox)
	}
	_ = alice.Close()

	// Scenario D: Sender restarts -> queued message survives
	alice2, err := node.Open(ctx, dirA, localTestConfig(), "pass-a-123")
	if err != nil {
		t.Fatal(err)
	}
	defer alice2.Close()
	if err := alice2.StartNetwork(ctx); err != nil {
		t.Fatal(err)
	}
	outbox2, _ := alice2.ListOutbox(ctx, 10)
	if len(outbox2) != 1 || outbox2[0].Status != "queued" {
		t.Fatalf("expected persisted queued item after restart, got %+v", outbox2)
	}

	// Scenario F: Two relays -> Bob fetches from both -> deduplicated to 1 message
	r1, err := node.Open(ctx, dirR1, localTestConfig(), "pass-r1-123")
	if err != nil {
		t.Fatal(err)
	}
	defer r1.Close()
	_ = r1.StartNetwork(ctx)

	r2, err := node.Open(ctx, dirR2, localTestConfig(), "pass-r2-123")
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	_ = r2.StartNetwork(ctx)

	if _, err := alice2.ConnectPeer(ctx, r1.Status(ctx).ListenAddrs[0]); err != nil {
		t.Fatal(err)
	}
	alice2.FlushOutbox(ctx)

	// Reopen Bob and connect to both relays
	bob2, err := node.Open(ctx, dirB, localTestConfig(), "pass-b-123")
	if err != nil {
		t.Fatal(err)
	}
	defer bob2.Close()
	_ = bob2.StartNetwork(ctx)
	_, _ = bob2.ConnectPeer(ctx, r1.Status(ctx).ListenAddrs[0])
	_, _ = bob2.ConnectPeer(ctx, r2.Status(ctx).ListenAddrs[0])
	bob2.PollRelays(ctx)
	bob2.PollRelays(ctx) // second poll must be idempotent

	msgs, err := bob2.ListMessages(ctx, "conv-1", 10, 0)
	if err != nil || len(msgs) != 1 || msgs[0].Body != "persisted-offline" {
		t.Fatalf("expected exactly 1 deduplicated message, got %+v (err=%v)", msgs, err)
	}
	_ = aliceID
	_ = events.ProtocolVersion
}

func TestStressConcurrentDirectBurst(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	alice, err := node.Open(ctx, t.TempDir(), localTestConfig(), "stress-a-123")
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Close()
	_ = alice.StartNetwork(ctx)

	bob, err := node.Open(ctx, t.TempDir(), localTestConfig(), "stress-b-123")
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Close()
	_ = bob.StartNetwork(ctx)

	aliceID, alicePeer, aliceSign, aliceExch := alice.PublicIdentityBundle()
	bobID, bobPeer, bobSign, bobExch := bob.PublicIdentityBundle()
	_ = alice.AddContact(ctx, bobID, "Bob", bobPeer, bobSign, bobExch)
	_ = bob.AddContact(ctx, aliceID, "Alice", alicePeer, aliceSign, aliceExch)
	_ = alice.CreateConversation(ctx, "stress-conv", "direct", "Bob", []string{bobID})
	_, _ = alice.ConnectPeer(ctx, bob.Status(ctx).ListenAddrs[0])

	const total = 40
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := alice.SendMessage(ctx, "stress-conv", bobID, fmt.Sprintf("burst-%02d", idx))
			if err != nil {
				t.Errorf("send %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	msgs, err := bob.ListMessages(ctx, "stress-conv", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != total {
		t.Fatalf("expected %d messages delivered under concurrency, got %d", total, len(msgs))
	}
}
