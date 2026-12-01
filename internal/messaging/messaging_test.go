package messaging

import (
	"context"
	"testing"

	"noor/internal/client"
	"noor/internal/identity"
	"noor/internal/protocol"
)

// fakeHub — tarmoqsiz Hub: bundle'lar va kiruvchi konvertlar xotirada.
type fakeHub struct {
	bundles map[string][]client.RemoteDevice
	inbox   map[int64][]client.Inbound
	from    client.Inbound // yuboruvchi (ID va qurilma) shablon
}

func (h *fakeHub) Bundles(_ context.Context, noorID string) ([]client.RemoteDevice, error) {
	return h.bundles[noorID], nil
}

func (h *fakeHub) Members(context.Context, string) ([]string, error) { return nil, nil }

func (h *fakeHub) Send(_ context.Context, _ string, dev int64, msgID, groupID string, payload []byte) (bool, error) {
	in := h.from
	in.ClientMsgID, in.GroupID, in.Payload = msgID, groupID, payload
	h.inbox[dev] = append(h.inbox[dev], in)
	return false, nil
}

func newPeer(t *testing.T, hub *fakeHub, noorID string, dev int64) *Engine {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := protocol.NewPreKeys(id, 1, 3)
	if err != nil {
		t.Fatal(err)
	}
	b, err := keys.Bundle(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	hub.bundles[noorID] = []client.RemoteDevice{{DeviceID: dev, Bundle: b}}
	return &Engine{ID: id, Keys: keys, Hub: hub, Sessions: &MemStore{}}
}

func TestRoundTripAndReplay(t *testing.T) {
	ctx := context.Background()
	hub := &fakeHub{bundles: map[string][]client.RemoteDevice{}, inbox: map[int64][]client.Inbound{}}
	alice := newPeer(t, hub, "NOOR-000001", 1)
	bob := newPeer(t, hub, "NOOR-000002", 2)

	hub.from = client.Inbound{SenderNoorID: "NOOR-000001", SenderDeviceID: 1}
	if n, err := alice.Send(ctx, "NOOR-000002", []byte("salom")); err != nil || n != 1 {
		t.Fatalf("send: n=%d err=%v", n, err)
	}
	first := hub.inbox[2][0]
	pt, err := bob.Receive(first)
	if err != nil || string(pt) != "salom" {
		t.Fatalf("receive: %q %v", pt, err)
	}
	// Xuddi shu konvertni qayta berish rad etilishi kerak (replay).
	if _, err = bob.Receive(first); err == nil {
		t.Fatal("replayed envelope was accepted")
	}

	hub.from = client.Inbound{SenderNoorID: "NOOR-000002", SenderDeviceID: 2}
	if _, err = bob.Send(ctx, "NOOR-000001", []byte("alik")); err != nil {
		t.Fatal(err)
	}
	if pt, err = alice.Receive(hub.inbox[1][0]); err != nil || string(pt) != "alik" {
		t.Fatalf("reply: %q %v", pt, err)
	}
}

func TestTamperedEnvelopeRejected(t *testing.T) {
	ctx := context.Background()
	hub := &fakeHub{bundles: map[string][]client.RemoteDevice{}, inbox: map[int64][]client.Inbound{}}
	alice := newPeer(t, hub, "NOOR-000001", 1)
	bob := newPeer(t, hub, "NOOR-000002", 2)
	hub.from = client.Inbound{SenderNoorID: "NOOR-000001", SenderDeviceID: 1}
	if _, err := alice.Send(ctx, "NOOR-000002", []byte("maxfiy")); err != nil {
		t.Fatal(err)
	}
	in := hub.inbox[2][0]
	in.Payload = append([]byte(nil), in.Payload...)
	in.Payload[len(in.Payload)-5] ^= 0x01
	if _, err := bob.Receive(in); err == nil {
		t.Fatal("tampered envelope was accepted")
	}
}
