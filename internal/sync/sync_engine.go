package sync

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	cryptobox "noor/internal/crypto"
	"noor/internal/database"
	"noor/internal/events"
)

// Engine applies signed conversation events deterministically and idempotently,
// enforcing author authorization for edits/deletions and tracking sync_state.
type Engine struct {
	db        *database.DB
	masterKey []byte
}

func NewEngine(db *database.DB, localMasterKey []byte) *Engine {
	return &Engine{db: db, masterKey: localMasterKey}
}

// ApplyEvent idempotently stores an event and updates materialized conversation state.
// plaintextPayload is encrypted with localMasterKey before writing to SQLite.
func (e *Engine) ApplyEvent(ctx context.Context, ev *events.Event, plaintextPayload []byte) (bool, error) {
	if ev == nil {
		return false, errors.New("nil event")
	}
	if !events.ValidEventType(ev.Type) {
		return false, fmt.Errorf("invalid event type: %s", ev.Type)
	}

	tx, err := e.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	// Idempotent deduplication by event_id or (device_id, device_seq)
	var existing int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM message_events WHERE event_id = ? OR (device_id = ? AND device_seq = ?)`,
		ev.EventID, ev.DeviceID, ev.DeviceSeq).Scan(&existing)
	if err == nil {
		return false, nil // already applied
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}

	// Ensure conversation exists
	now := time.Now().Unix()
	_, err = tx.ExecContext(ctx, `
		INSERT INTO p2p_conversations (id, kind, title, created_by, created_at, updated_at)
		VALUES (?, 'direct', ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET updated_at = MAX(updated_at, excluded.updated_at)`,
		ev.ConversationID, ev.ConversationID, ev.AuthorID, now, now,
	)
	if err != nil {
		return false, err
	}

	nonce, ct, err := cryptobox.Encrypt(e.masterKey, plaintextPayload, []byte(ev.EventID))
	if err != nil {
		return false, fmt.Errorf("encrypt local event: %w", err)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO message_events (event_id, conversation_id, author_id, device_id, device_seq, lamport_ts, wall_ts, event_type, target_event_id, payload_nonce, payload_ciphertext, protocol_version, signature, received_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.EventID, ev.ConversationID, ev.AuthorID, ev.DeviceID, ev.DeviceSeq, ev.LamportTS, ev.WallTS,
		string(ev.Type), ev.TargetEventID, nonce, ct, ev.ProtocolVersion, ev.Signature, now,
	)
	if err != nil {
		return false, err
	}

	switch ev.Type {
	case events.TypeMessageCreated:
		_, err = tx.ExecContext(ctx, `
			INSERT INTO p2p_messages (message_id, conversation_id, author_id, device_id, lamport_ts, wall_ts, body_nonce, body_ciphertext, delivery_status, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'delivered', ?)
			ON CONFLICT(message_id) DO NOTHING`,
			ev.EventID, ev.ConversationID, ev.AuthorID, ev.DeviceID, ev.LamportTS, ev.WallTS, nonce, ct, now,
		)
	case events.TypeMessageEdited:
		var origAuthor string
		if qErr := tx.QueryRowContext(ctx, `SELECT author_id FROM p2p_messages WHERE message_id = ?`, ev.TargetEventID).Scan(&origAuthor); qErr == nil {
			if origAuthor != ev.AuthorID {
				_, _ = tx.ExecContext(ctx, `INSERT INTO audit_log (event_type, actor_id, target_id, detail, created_at) VALUES ('unauthorized_edit', ?, ?, 'author mismatch', ?)`, ev.AuthorID, ev.TargetEventID, now)
				return false, errors.New("unauthorized edit: author mismatch")
			}
			_, err = tx.ExecContext(ctx, `UPDATE p2p_messages SET body_nonce = ?, body_ciphertext = ?, edited = 1, updated_at = ? WHERE message_id = ?`, nonce, ct, now, ev.TargetEventID)
		}
	case events.TypeMessageDeleted:
		var origAuthor string
		if qErr := tx.QueryRowContext(ctx, `SELECT author_id FROM p2p_messages WHERE message_id = ?`, ev.TargetEventID).Scan(&origAuthor); qErr == nil {
			if origAuthor != ev.AuthorID {
				_, _ = tx.ExecContext(ctx, `INSERT INTO audit_log (event_type, actor_id, target_id, detail, created_at) VALUES ('unauthorized_delete', ?, ?, 'author mismatch', ?)`, ev.AuthorID, ev.TargetEventID, now)
				return false, errors.New("unauthorized delete: author mismatch")
			}
			delNonce, delCT, _ := cryptobox.Encrypt(e.masterKey, []byte("[deleted]"), []byte(ev.TargetEventID))
			_, err = tx.ExecContext(ctx, `UPDATE p2p_messages SET body_nonce = ?, body_ciphertext = ?, deleted = 1, updated_at = ? WHERE message_id = ?`, delNonce, delCT, now, ev.TargetEventID)
		}
	case events.TypeReactionAdded, events.TypeReactionRemoved:
		var rawJSON string
		if qErr := tx.QueryRowContext(ctx, `SELECT reactions_json FROM p2p_messages WHERE message_id = ?`, ev.TargetEventID).Scan(&rawJSON); qErr == nil {
			reactions := map[string][]string{}
			_ = json.Unmarshal([]byte(rawJSON), &reactions)
			emoji := string(plaintextPayload)
			if ev.Type == events.TypeReactionAdded {
				list := reactions[emoji]
				found := false
				for _, u := range list {
					if u == ev.AuthorID {
						found = true
						break
					}
				}
				if !found {
					reactions[emoji] = append(list, ev.AuthorID)
				}
			} else {
				list := reactions[emoji]
				var filtered []string
				for _, u := range list {
					if u != ev.AuthorID {
						filtered = append(filtered, u)
					}
				}
				if len(filtered) == 0 {
					delete(reactions, emoji)
				} else {
					reactions[emoji] = filtered
				}
			}
			enc, _ := json.Marshal(reactions)
			_, err = tx.ExecContext(ctx, `UPDATE p2p_messages SET reactions_json = ?, updated_at = ? WHERE message_id = ?`, string(enc), now, ev.TargetEventID)
		}
	}
	if err != nil {
		return false, err
	}

	// Update causal sync state
	_, err = tx.ExecContext(ctx, `
		INSERT INTO sync_state (peer_device_id, conversation_id, last_seq, last_lamport_ts, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(peer_device_id, conversation_id) DO UPDATE SET
			last_seq = MAX(last_seq, excluded.last_seq),
			last_lamport_ts = MAX(last_lamport_ts, excluded.last_lamport_ts),
			updated_at = excluded.updated_at`,
		ev.DeviceID, ev.ConversationID, ev.DeviceSeq, ev.LamportTS, now,
	)
	if err != nil {
		return false, err
	}

	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
