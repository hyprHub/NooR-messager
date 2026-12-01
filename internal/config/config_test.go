package config

import (
	"path/filepath"
	"testing"
)

func TestDefaultsAndValidate(t *testing.T) {
	c := Defaults()
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults should validate: %v", err)
	}
	if !c.Network.EnableMDNS || !c.Network.EnableDHT {
		t.Fatal("expected mDNS and DHT enabled by default")
	}
	if c.Relay.MaxTotalBytes <= 0 || c.Relay.MaxPerPeerBytes <= 0 {
		t.Fatal("expected bounded relay quotas")
	}
}

func TestSaveAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	c := Defaults()
	c.Network.MaxPeers = 128
	c.Network.BootstrapPeers = []string{"/ip4/127.0.0.1/tcp/4001/p2p/12D3KooWTest"}
	c.Log.Level = "debug"

	if err := c.Save(path); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded.Network.MaxPeers != 128 {
		t.Fatalf("got max_peers=%d, want 128", loaded.Network.MaxPeers)
	}
	if len(loaded.Network.BootstrapPeers) != 1 {
		t.Fatalf("got %d bootstrap peers, want 1", len(loaded.Network.BootstrapPeers))
	}
	if loaded.Log.Level != "debug" {
		t.Fatalf("got log.level=%q, want debug", loaded.Log.Level)
	}
}

func TestInvalidBoundsRejected(t *testing.T) {
	c := Defaults()
	c.Relay.MaxHopCount = 99
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for excessive hop count")
	}
	c = Defaults()
	c.Relay.MaxMessageBytes = 100
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for too small max_message_bytes")
	}
}
