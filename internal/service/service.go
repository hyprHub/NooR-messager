package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"noor/internal/ipc"
	"noor/internal/logging"
)

// Stop sends a graceful shutdown request via authenticated local IPC.
func Stop(dataDir string) error {
	c, _, err := ipc.DiscoverClient(dataDir)
	if err != nil {
		return fmt.Errorf("node does not appear to be running (%w)", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Stop(ctx); err != nil {
		return err
	}
	return nil
}

// Status checks whether the background NOOR node is running and returns its status summary.
func Status(dataDir string) (string, error) {
	c, info, err := ipc.DiscoverClient(dataDir)
	if err != nil {
		return "stopped", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	st, err := c.Status(ctx)
	if err != nil {
		return "stopped (stale ipc.info)", nil
	}
	return fmt.Sprintf("running (pid=%d, noor_id=%s, peer_id=%s, peers=%d, outbox=%d)",
		info.PID, st.NoorID, st.PeerID, st.ConnectedPeers, st.OutboxQueued), nil
}

// Logs reads the tail of the node's log file.
func Logs(dataDir string, lines int) ([]string, error) {
	p := filepath.Join(dataDir, "logs", "noor.log")
	if _, err := os.Stat(p); err != nil {
		return nil, err
	}
	return logging.ReadTail(p, lines)
}
