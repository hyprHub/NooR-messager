package relay

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"noor/internal/config"
	"noor/internal/database"
	"noor/internal/events"
)

// Stats summarizes the local node's relay storage state.
type Stats struct {
	StoredCount int   `json:"stored_count"`
	TotalBytes  int64 `json:"total_bytes"`
	MaxBytes    int64 `json:"max_bytes"`
}

// Engine implements encrypted store-and-forward relaying with strict quotas,
// TTL expiration, hop limits, deduplication, and per-peer rate limiting.
type Engine struct {
	db  *database.DB
	cfg config.RelayConfig

	mu    sync.Mutex
	rates map[string]rateWindow
}

type rateWindow struct {
	windowStart time.Time
	count       int
}

func NewEngine(db *database.DB, cfg config.RelayConfig) *Engine {
	if cfg.MaxTotalBytes <= 0 {
		cfg.MaxTotalBytes = 64 * 1024 * 1024
	}
	if cfg.MaxPerPeerBytes <= 0 {
		cfg.MaxPerPeerBytes = 4 * 1024 * 1024
	}
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = 512 * 1024
	}
	if cfg.MaxHopCount <= 0 {
		cfg.MaxHopCount = 4
	}
	if cfg.RateLimitPerMin <= 0 {
		cfg.RateLimitPerMin = 120
	}
	return &Engine{
		db:    db,
		cfg:   cfg,
		rates: make(map[string]rateWindow),
	}
}

func (e *Engine) allowRate(peerKey string, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	w := e.rates[peerKey]
	if now.Sub(w.windowStart) >= time.Minute {
		w = rateWindow{windowStart: now, count: 1}
		e.rates[peerKey] = w
		return true
	}
	if w.count >= e.cfg.RateLimitPerMin {
		return false
	}
	w.count++
	e.rates[peerKey] = w
	return true
}

// Store validates and persists an encrypted envelope without ever decrypting it.
func (e *Engine) Store(ctx context.Context, fromPeer string, raw []byte) error {
	now := time.Now()
	if !e.allowRate(fromPeer, now) {
		return errors.New("relay rate limit exceeded")
	}
	if len(raw) == 0 || len(raw) > e.cfg.MaxMessageBytes {
		return fmt.Errorf("envelope size %d outside bounds (1..%d)", len(raw), e.cfg.MaxMessageBytes)
	}
	env, err := events.UnmarshalEnvelope(raw)
	if err != nil {
		return fmt.Errorf("malformed envelope: %w", err)
	}
	if err := events.VerifyEnvelope(env, now, e.cfg.MaxHopCount); err != nil {
		return fmt.Errorf("invalid envelope: %w", err)
	}
	if env.HopCount >= e.cfg.MaxHopCount {
		return errors.New("hop limit reached")
	}

	// Check duplicate first
	var exists int
	err = e.db.QueryRowContext(ctx, `SELECT 1 FROM relay_queue WHERE message_id = ?`, env.MessageID).Scan(&exists)
	if err == nil {
		return nil // idempotent deduplication
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	// Enforce global and per-recipient storage quotas
	var totalBytes, peerBytes int64
	if err := e.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(size_bytes), 0) FROM relay_queue WHERE expires_at > ?`, now.Unix()).Scan(&totalBytes); err != nil {
		return err
	}
	if totalBytes+int64(len(raw)) > e.cfg.MaxTotalBytes {
		return errors.New("relay global storage quota exceeded")
	}
	if err := e.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(size_bytes), 0) FROM relay_queue WHERE recipient_routing_id = ? AND expires_at > ?`, env.RecipientRoutingID, now.Unix()).Scan(&peerBytes); err != nil {
		return err
	}
	if peerBytes+int64(len(raw)) > e.cfg.MaxPerPeerBytes {
		return errors.New("relay per-recipient storage quota exceeded")
	}

	// Increment hop count in stored copy
	env.HopCount++
	storedBytes, err := env.Marshal()
	if err != nil {
		return err
	}
	_, err = e.db.ExecContext(ctx, `
		INSERT INTO relay_queue (message_id, sender_id, recipient_routing_id, envelope_bytes, size_bytes, hop_count, protocol_version, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(message_id) DO NOTHING`,
		env.MessageID, env.SenderID, env.RecipientRoutingID, storedBytes, len(storedBytes), env.HopCount, env.ProtocolVersion, env.CreatedAt, env.ExpiresAt,
	)
	return err
}

// FetchForRecipient returns up to limit unexpired encrypted envelopes for routingID.
func (e *Engine) FetchForRecipient(ctx context.Context, routingID string, limit int) ([][]byte, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	now := time.Now().Unix()
	rows, err := e.db.QueryContext(ctx, `
		SELECT envelope_bytes FROM relay_queue
		WHERE recipient_routing_id = ? AND expires_at > ?
		ORDER BY created_at ASC LIMIT ?`,
		routingID, now, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out [][]byte
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// Acknowledge deletes a relayed message once the recipient confirms delivery.
func (e *Engine) Acknowledge(ctx context.Context, messageID, routingID string) error {
	_, err := e.db.ExecContext(ctx, `DELETE FROM relay_queue WHERE message_id = ? AND recipient_routing_id = ?`, messageID, routingID)
	return err
}

// CleanupExpired removes expired items from the relay queue.
func (e *Engine) CleanupExpired(ctx context.Context) (int64, error) {
	res, err := e.db.ExecContext(ctx, `DELETE FROM relay_queue WHERE expires_at <= ?`, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Stats returns current relay queue usage.
func (e *Engine) Stats(ctx context.Context) (Stats, error) {
	var st Stats
	st.MaxBytes = e.cfg.MaxTotalBytes
	err := e.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM relay_queue WHERE expires_at > ?`, time.Now().Unix()).Scan(&st.StoredCount, &st.TotalBytes)
	return st, err
}
