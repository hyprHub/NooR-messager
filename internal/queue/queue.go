package queue

import (
	"context"
	"database/sql"
	"errors"
	"math/rand"
	"time"

	"noor/internal/config"
	"noor/internal/database"
)

type OutboxItem struct {
	MessageID         string `json:"message_id"`
	ConversationID    string `json:"conversation_id"`
	RecipientID       string `json:"recipient_id"`
	RecipientDeviceID string `json:"recipient_device_id"`
	EnvelopeBytes     []byte `json:"envelope_bytes"`
	Status            string `json:"status"`
	RetryCount        int    `json:"retry_count"`
	NextRetryAt       int64  `json:"next_retry_at"`
	ExpiresAt         int64  `json:"expires_at"`
	LastError         string `json:"last_error"`
	CreatedAt         int64  `json:"created_at"`
}

// Manager handles persistent outbox retries, expiration, and inbox replay/dedup.
type Manager struct {
	db  *database.DB
	cfg config.QueueConfig
}

func NewManager(db *database.DB, cfg config.QueueConfig) *Manager {
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 20
	}
	if cfg.BaseRetrySec <= 0 {
		cfg.BaseRetrySec = 2
	}
	if cfg.MaxRetrySec <= 0 {
		cfg.MaxRetrySec = 300
	}
	if cfg.OutboxTTLHours <= 0 {
		cfg.OutboxTTLHours = 168
	}
	return &Manager{db: db, cfg: cfg}
}

// EnqueueOutbox persists an encrypted envelope in the local outbox.
func (m *Manager) EnqueueOutbox(ctx context.Context, msgID, convID, recipientID, recipientDeviceID string, envBytes []byte) error {
	now := time.Now()
	expires := now.Add(time.Duration(m.cfg.OutboxTTLHours) * time.Hour)
	_, err := m.db.ExecContext(ctx, `
		INSERT INTO outbox (message_id, conversation_id, recipient_id, recipient_device_id, envelope_bytes, status, retry_count, next_retry_at, expires_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 'queued', 0, ?, ?, ?, ?)
		ON CONFLICT(message_id) DO NOTHING`,
		msgID, convID, recipientID, recipientDeviceID, envBytes, now.Unix(), expires.Unix(), now.Unix(), now.Unix(),
	)
	return err
}

// DueForRetry returns queued outbox items ready to be retried.
func (m *Manager) DueForRetry(ctx context.Context, limit int) ([]OutboxItem, error) {
	if limit <= 0 {
		limit = 50
	}
	now := time.Now().Unix()
	rows, err := m.db.QueryContext(ctx, `
		SELECT message_id, conversation_id, recipient_id, recipient_device_id, envelope_bytes, status, retry_count, next_retry_at, expires_at, last_error, created_at
		FROM outbox
		WHERE status IN ('queued', 'relayed') AND next_retry_at <= ? AND expires_at > ?
		ORDER BY created_at ASC LIMIT ?`,
		now, now, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []OutboxItem
	for rows.Next() {
		var it OutboxItem
		if err := rows.Scan(&it.MessageID, &it.ConversationID, &it.RecipientID, &it.RecipientDeviceID, &it.EnvelopeBytes, &it.Status, &it.RetryCount, &it.NextRetryAt, &it.ExpiresAt, &it.LastError, &it.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return items, rows.Err()
}

// RecordRetryFailure increments retry_count with exponential backoff + jitter,
// or marks permanently failed if MaxRetries is reached.
func (m *Manager) RecordRetryFailure(ctx context.Context, msgID, errMsg string) error {
	var retries int
	err := m.db.QueryRowContext(ctx, `SELECT retry_count FROM outbox WHERE message_id = ?`, msgID).Scan(&retries)
	if err != nil {
		return err
	}
	retries++
	now := time.Now().Unix()
	if retries >= m.cfg.MaxRetries {
		_, err = m.db.ExecContext(ctx, `UPDATE outbox SET status = 'failed', retry_count = ?, last_error = ?, updated_at = ? WHERE message_id = ?`, retries, errMsg, now, msgID)
		if err == nil {
			_, _ = m.db.ExecContext(ctx, `UPDATE p2p_messages SET delivery_status = 'failed', status_reason = ?, updated_at = ? WHERE message_id = ?`, errMsg, now, msgID)
		}
		return err
	}
	delay := m.cfg.BaseRetrySec * (1 << min(retries, 10))
	if delay > m.cfg.MaxRetrySec {
		delay = m.cfg.MaxRetrySec
	}
	jitter := rand.Intn(max(1, delay/4))
	nextAt := now + int64(delay+jitter)
	_, err = m.db.ExecContext(ctx, `UPDATE outbox SET retry_count = ?, next_retry_at = ?, last_error = ?, updated_at = ? WHERE message_id = ?`, retries, nextAt, errMsg, now, msgID)
	return err
}

// UpdateStatus updates delivery status in both outbox and p2p_messages.
func (m *Manager) UpdateStatus(ctx context.Context, msgID, status, reason string) error {
	now := time.Now().Unix()
	if _, err := m.db.ExecContext(ctx, `UPDATE outbox SET status = ?, last_error = ?, updated_at = ? WHERE message_id = ?`, status, reason, now, msgID); err != nil {
		return err
	}
	_, err := m.db.ExecContext(ctx, `UPDATE p2p_messages SET delivery_status = ?, status_reason = ?, updated_at = ? WHERE message_id = ?`, status, reason, now, msgID)
	return err
}

// ExpireDue marks expired queued/relayed items as expired and prunes old inbox dedup records.
func (m *Manager) ExpireDue(ctx context.Context) (int64, error) {
	now := time.Now().Unix()
	res, err := m.db.ExecContext(ctx, `UPDATE outbox SET status = 'expired', last_error = 'TTL expired before delivery', updated_at = ? WHERE status IN ('queued', 'relayed') AND expires_at <= ?`, now, now)
	if err != nil {
		return 0, err
	}
	_, _ = m.db.ExecContext(ctx, `UPDATE p2p_messages SET delivery_status = 'expired', status_reason = 'TTL expired before delivery', updated_at = ? WHERE delivery_status IN ('queued', 'relayed') AND message_id IN (SELECT message_id FROM outbox WHERE status = 'expired')`, now)
	_, _ = m.db.ExecContext(ctx, `DELETE FROM inbox WHERE expires_at <= ?`, now)
	return res.RowsAffected()
}

// ListOutbox returns recent outbox items for TUI Queue screen.
func (m *Manager) ListOutbox(ctx context.Context, limit int) ([]OutboxItem, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := m.db.QueryContext(ctx, `
		SELECT message_id, conversation_id, recipient_id, recipient_device_id, envelope_bytes, status, retry_count, next_retry_at, expires_at, last_error, created_at
		FROM outbox ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []OutboxItem
	for rows.Next() {
		var it OutboxItem
		if err := rows.Scan(&it.MessageID, &it.ConversationID, &it.RecipientID, &it.RecipientDeviceID, &it.EnvelopeBytes, &it.Status, &it.RetryCount, &it.NextRetryAt, &it.ExpiresAt, &it.LastError, &it.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return items, rows.Err()
}

// CheckAndMarkInboxSeen returns true if msgID was already processed (replay/duplicate).
// If not seen, it atomically records msgID in inbox.
func (m *Manager) CheckAndMarkInboxSeen(ctx context.Context, msgID, senderID, deviceID string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	now := time.Now()
	var existing int
	err := m.db.QueryRowContext(ctx, `SELECT 1 FROM inbox WHERE message_id = ?`, msgID).Scan(&existing)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	_, err = m.db.ExecContext(ctx, `INSERT INTO inbox (message_id, sender_id, sender_device_id, received_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		msgID, senderID, deviceID, now.Unix(), now.Add(ttl).Unix())
	if err != nil {
		return false, err
	}
	return false, nil
}
