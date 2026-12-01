package network

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"noor/internal/config"
	"noor/internal/identity"
	"noor/internal/logging"
)

func TestTwoNodesDirectCommunication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	id1, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	id2, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}

	cfg1 := config.Defaults()
	cfg1.Network.ListenAddrs = []string{"/ip4/127.0.0.1/tcp/0"}
	cfg1.Network.EnableMDNS = false
	cfg1.Network.EnableDHT = false

	cfg2 := config.Defaults()
	cfg2.Network.ListenAddrs = []string{"/ip4/127.0.0.1/tcp/0"}
	cfg2.Network.EnableMDNS = false
	cfg2.Network.EnableDHT = false

	var received atomic.Bool
	log := logging.New("warn", "text", nil)

	h1, err := NewHost(ctx, cfg1, id1.SigningPrivate, log, nil)
	if err != nil {
		t.Fatalf("host1: %v", err)
	}
	defer h1.Close()

	h2, err := NewHost(ctx, cfg2, id2.SigningPrivate, log, func(ctx context.Context, from peer.ID, f Frame) (*Frame, error) {
		if f.Type == FramePing && string(f.Payload) == "hello-noor" {
			received.Store(true)
			return &Frame{Version: ProtocolVersion, Type: FramePong, Payload: []byte("pong-noor")}, nil
		}
		return nil, nil
	})
	if err != nil {
		t.Fatalf("host2: %v", err)
	}
	defer h2.Close()

	addrs2 := h2.Addrs()
	if len(addrs2) == 0 {
		t.Fatal("host2 has no listen addresses")
	}
	pid2, err := h1.ConnectAddr(ctx, addrs2[0])
	if err != nil {
		t.Fatalf("connect h1->h2: %v", err)
	}

	resp, err := h1.SendFrame(ctx, pid2, Frame{Type: FramePing, Payload: []byte("hello-noor")}, true)
	if err != nil {
		t.Fatalf("send frame: %v", err)
	}
	if !received.Load() || resp == nil || resp.Type != FramePong || string(resp.Payload) != "pong-noor" {
		t.Fatalf("unexpected response: %+v, received=%v", resp, received.Load())
	}
}
