package node

import (
	"context"
	"testing"
	"time"

	"noor/internal/config"
)

func testNodeConfig() *config.Config {
	c := config.Defaults()
	c.Network.ListenAddrs = []string{"/ip4/127.0.0.1/tcp/0"}
	c.Network.EnableMDNS = false
	c.Network.EnableDHT = false
	c.Security.UseOSKeystore = false
	return c
}

func TestDirectAndOfflineRelayMessaging(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dirA := t.TempDir()
	dirB := t.TempDir()
	dirR := t.TempDir()

	alice, err := Open(ctx, dirA, testNodeConfig(), "alice-pass-123")
	if err != nil {
		t.Fatalf("open alice: %v", err)
	}
	defer alice.Close()
	if err := alice.StartNetwork(ctx); err != nil {
		t.Fatal(err)
	}

	bob, err := Open(ctx, dirB, testNodeConfig(), "bob-pass-123")
	if err != nil {
		t.Fatalf("open bob: %v", err)
	}
	if err := bob.StartNetwork(ctx); err != nil {
		t.Fatal(err)
	}

	relayNode, err := Open(ctx, dirR, testNodeConfig(), "relay-pass-123")
	if err != nil {
		t.Fatalf("open relay: %v", err)
	}
	defer relayNode.Close()
	if err := relayNode.StartNetwork(ctx); err != nil {
		t.Fatal(err)
	}

	aliceID, alicePeer, aliceSign, aliceExch := alice.PublicIdentityBundle()
	bobID, bobPeer, bobSign, bobExch := bob.PublicIdentityBundle()

	if err := alice.AddContact(ctx, bobID, "Bob", bobPeer, bobSign, bobExch); err != nil {
		t.Fatal(err)
	}
	if err := bob.AddContact(ctx, aliceID, "Alice", alicePeer, aliceSign, aliceExch); err != nil {
		t.Fatal(err)
	}
	if err := alice.CreateConversation(ctx, "conv-ab", "direct", "Bob", []string{bobID}); err != nil {
		t.Fatal(err)
	}

	// Scenario A: Direct P2P delivery (Alice -> Bob)
	if _, err := alice.ConnectPeer(ctx, bob.Status(ctx).ListenAddrs[0]); err != nil {
		t.Fatalf("connect alice->bob: %v", err)
	}
	msgID, err := alice.SendMessage(ctx, "conv-ab", bobID, "direct hello")
	if err != nil {
		t.Fatalf("send direct: %v", err)
	}
	msgs, err := bob.ListMessages(ctx, "conv-ab", 10, 0)
	if err != nil || len(msgs) != 1 || msgs[0].Body != "direct hello" {
		t.Fatalf("bob did not receive direct message: msgs=%+v err=%v", msgs, err)
	}
	_ = msgID

	// Scenario B & E: Bob goes offline, Alice sends via Relay, Bob reconnects and fetches!
	_ = bob.Close()

	if _, err := alice.ConnectPeer(ctx, relayNode.Status(ctx).ListenAddrs[0]); err != nil {
		t.Fatalf("connect alice->relay: %v", err)
	}
	if _, err := alice.SendMessage(ctx, "conv-ab", bobID, "offline relay hello"); err != nil {
		t.Fatalf("send via relay: %v", err)
	}

	// Verify relay stored the encrypted item
	if relayNode.Status(ctx).RelayStored != 1 {
		t.Fatalf("expected 1 stored relay item, got %d", relayNode.Status(ctx).RelayStored)
	}

	// Bob restarts from disk, connects to relay, and polls
	bob2, err := Open(ctx, dirB, testNodeConfig(), "bob-pass-123")
	if err != nil {
		t.Fatalf("reopen bob: %v", err)
	}
	defer bob2.Close()
	if err := bob2.StartNetwork(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := bob2.ConnectPeer(ctx, relayNode.Status(ctx).ListenAddrs[0]); err != nil {
		t.Fatalf("connect bob2->relay: %v", err)
	}
	bob2.PollRelays(ctx)

	msgs2, err := bob2.ListMessages(ctx, "conv-ab", 10, 0)
	if err != nil || len(msgs2) != 2 || msgs2[1].Body != "offline relay hello" {
		t.Fatalf("bob2 did not receive offline relayed message: msgs=%+v err=%v", msgs2, err)
	}
}
