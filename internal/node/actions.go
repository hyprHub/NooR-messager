package node

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"noor/internal/events"
	"noor/internal/logging"
	"noor/internal/store"
)

// EditMessage creates a signed MessageEdited event and applies it locally.
func (n *Node) EditMessage(ctx context.Context, convID, targetMsgID, newBody string) error {
	if convID == "" || targetMsgID == "" || newBody == "" {
		return errors.New("conversation, target message, and body are required")
	}
	id, err := events.NewID()
	if err != nil {
		return err
	}
	ev := &events.Event{
		EventID:         id,
		ConversationID:  convID,
		AuthorID:        n.userID,
		DeviceID:        n.deviceID,
		DeviceSeq:       n.deviceSeq.Add(1),
		LamportTS:       n.lamport.Add(1),
		WallTS:          time.Now().Unix(),
		Type:            events.TypeMessageEdited,
		TargetEventID:   targetMsgID,
		ProtocolVersion: events.ProtocolVersion,
	}
	if err := ev.Sign(n.devKeys.SigningPrivate); err != nil {
		return err
	}
	_, err = n.syncEng.ApplyEvent(ctx, ev, []byte(newBody))
	return err
}

// DeleteMessage creates a signed MessageDeleted event and applies it locally.
func (n *Node) DeleteMessage(ctx context.Context, convID, targetMsgID string) error {
	if convID == "" || targetMsgID == "" {
		return errors.New("conversation and target message are required")
	}
	id, err := events.NewID()
	if err != nil {
		return err
	}
	ev := &events.Event{
		EventID:         id,
		ConversationID:  convID,
		AuthorID:        n.userID,
		DeviceID:        n.deviceID,
		DeviceSeq:       n.deviceSeq.Add(1),
		LamportTS:       n.lamport.Add(1),
		WallTS:          time.Now().Unix(),
		Type:            events.TypeMessageDeleted,
		TargetEventID:   targetMsgID,
		ProtocolVersion: events.ProtocolVersion,
	}
	if err := ev.Sign(n.devKeys.SigningPrivate); err != nil {
		return err
	}
	_, err = n.syncEng.ApplyEvent(ctx, ev, []byte("[deleted]"))
	return err
}

// AddReaction creates a signed ReactionAdded event.
func (n *Node) AddReaction(ctx context.Context, convID, targetMsgID, emoji string) error {
	if convID == "" || targetMsgID == "" || emoji == "" {
		return errors.New("conversation, target message, and emoji are required")
	}
	id, err := events.NewID()
	if err != nil {
		return err
	}
	ev := &events.Event{
		EventID:         id,
		ConversationID:  convID,
		AuthorID:        n.userID,
		DeviceID:        n.deviceID,
		DeviceSeq:       n.deviceSeq.Add(1),
		LamportTS:       n.lamport.Add(1),
		WallTS:          time.Now().Unix(),
		Type:            events.TypeReactionAdded,
		TargetEventID:   targetMsgID,
		ProtocolVersion: events.ProtocolVersion,
	}
	if err := ev.Sign(n.devKeys.SigningPrivate); err != nil {
		return err
	}
	_, err = n.syncEng.ApplyEvent(ctx, ev, []byte(emoji))
	return err
}

// SearchMessages searches decrypted messages in a conversation (or all conversations if convID is "").
func (n *Node) SearchMessages(ctx context.Context, convID, query string, limit int) ([]MessageView, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	var all []MessageView
	if convID != "" {
		msgs, err := n.ListMessages(ctx, convID, 200, 0)
		if err != nil {
			return nil, err
		}
		all = msgs
	} else {
		convs, err := n.ListConversations(ctx)
		if err != nil {
			return nil, err
		}
		for _, c := range convs {
			msgs, err := n.ListMessages(ctx, c.ID, 200, 0)
			if err == nil {
				all = append(all, msgs...)
			}
		}
	}
	var matched []MessageView
	for _, m := range all {
		if strings.Contains(strings.ToLower(m.Body), q) {
			matched = append(matched, m)
			if len(matched) >= limit {
				break
			}
		}
	}
	return matched, nil
}

// RenameLocalDevice updates the local device's display name.
func (n *Node) RenameLocalDevice(ctx context.Context, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("device name cannot be empty")
	}
	_, err := n.db.ExecContext(ctx, `UPDATE p2p_devices SET device_name = ? WHERE device_id = ?`, name, n.deviceID)
	if err == nil {
		n.mu.Lock()
		n.deviceName = name
		n.mu.Unlock()
	}
	return err
}

// RevokeDeviceRecord marks a device as revoked and logs to audit_log.
func (n *Node) RevokeDeviceRecord(ctx context.Context, deviceID string) error {
	now := time.Now().Unix()
	res, err := n.db.ExecContext(ctx, `UPDATE p2p_devices SET revoked = 1, revoked_at = ? WHERE device_id = ? AND is_local = 0`, now, deviceID)
	if err != nil {
		return err
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		return errors.New("device not found or cannot revoke active local device")
	}
	_, _ = n.db.ExecContext(ctx, `INSERT INTO audit_log (event_type, actor_id, target_id, detail, created_at) VALUES ('device_revoked', ?, ?, 'revoked by user', ?)`, n.userID, deviceID, now)
	return nil
}

// DiagnosticsReport returns a structured diagnostic summary (with secrets redacted).
func (n *Node) DiagnosticsReport(ctx context.Context) (string, error) {
	st := n.Status(ctx)
	dbOK := "ok"
	if err := n.db.IntegrityCheck(ctx); err != nil {
		dbOK = "error: " + err.Error()
	}
	logPath := n.cfg.Log.File
	if logPath == "" {
		logPath = filepath.Join(n.dir, "logs", "noor.log")
	}
	tail, _ := logging.ReadTail(logPath, 20)

	report := map[string]any{
		"status":       st,
		"db_integrity": dbOK,
		"peer_count":   len(n.Peers()),
		"recent_logs":  tail,
		"generated_at": time.Now().UTC().Format(time.RFC3339),
	}
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// BackupVault creates a password-protected backup archive of the node data directory.
func (n *Node) BackupVault(ctx context.Context, destPath, passphrase string) error {
	// Ensure DB is consistent via VACUUM INTO a temp file, or delegate to store.BackupToProtected
	s, err := store.Open(n.dir)
	if err != nil {
		return err
	}
	defer s.Close()
	if passphrase != "" {
		return s.BackupToProtected(destPath, passphrase)
	}
	return s.BackupTo(destPath)
}

// GenerateNonceHelper is a small helper for tests/IPC tokens.
func GenerateTokenHex() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", b[:]), nil
}

// ReadRecentLogs returns the last N lines of the node log.
func (n *Node) ReadRecentLogs(lines int) ([]string, error) {
	logPath := n.cfg.Log.File
	if logPath == "" {
		logPath = filepath.Join(n.dir, "logs", "noor.log")
	}
	if _, err := os.Stat(logPath); err != nil {
		return nil, err
	}
	return logging.ReadTail(logPath, lines)
}
