package ipc

import (
	"context"
	"net/http"
	"testing"
	"time"

	"noor/internal/config"
	"noor/internal/node"
)

func TestIPCAuthAndStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Network.ListenAddrs = []string{"/ip4/127.0.0.1/tcp/0"}
	cfg.Network.EnableMDNS = false
	cfg.Network.EnableDHT = false
	cfg.Security.UseOSKeystore = false

	n, err := node.Open(ctx, dir, cfg, "test-pass-123")
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()

	srv, err := StartServer(n, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Unauthenticated request must be rejected
	resp, err := http.Get("http://" + srv.Addr() + "/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthorized, got %d", resp.StatusCode)
	}

	// Authenticated client succeeds
	c, _, err := DiscoverClient(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.NoorID == "" {
		t.Fatal("expected non-empty NoorID")
	}
}
