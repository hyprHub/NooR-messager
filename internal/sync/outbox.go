// Package sync implements client-side offline outbox and reconnect flush
// (Phase 9). Server-side offline_queue already delivers envelopes to devices
// that were offline when the message was sent; this package queues messages
// the local client could not send because the network was unavailable.
package sync

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Outbox is a durable queue of plaintexts waiting to be encrypted and sent.
type Outbox struct {
	DB *sql.DB
}

// Item is one queued message.
type Item struct {
	ID          int64
	ClientMsgID string
	ToNoorID    string
	GroupID     string
	Plaintext   []byte
	CreatedAt   string
	Attempts    int
	LastError   string
}

// Enqueue stores a message to be sent later. clientMsgID must be unique.
func (o *Outbox) Enqueue(ctx context.Context, clientMsgID, to, group string, plaintext []byte) error {
	if clientMsgID == "" || to == "" || len(plaintext) == 0 {
		return errors.New("outbox: missing fields")
	}
	_, err := o.DB.ExecContext(ctx,
		`INSERT INTO offline_outbox (client_msg_id, to_noor_id, group_id, plaintext) VALUES (?,?,?,?)`,
		clientMsgID, to, group, plaintext)
	return err
}

// List returns oldest items first, up to limit.
func (o *Outbox) List(ctx context.Context, limit int) ([]Item, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := o.DB.QueryContext(ctx,
		`SELECT id, client_msg_id, to_noor_id, group_id, plaintext, created_at, attempts, last_error
		 FROM offline_outbox ORDER BY id ASC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		var it Item
		if err := rows.Scan(&it.ID, &it.ClientMsgID, &it.ToNoorID, &it.GroupID, &it.Plaintext, &it.CreatedAt, &it.Attempts, &it.LastError); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// Remove deletes a successfully sent item by client_msg_id.
func (o *Outbox) Remove(ctx context.Context, clientMsgID string) error {
	_, err := o.DB.ExecContext(ctx, `DELETE FROM offline_outbox WHERE client_msg_id=?`, clientMsgID)
	return err
}

// MarkAttempt records a failed send.
func (o *Outbox) MarkAttempt(ctx context.Context, clientMsgID, errMsg string) error {
	_, err := o.DB.ExecContext(ctx,
		`UPDATE offline_outbox SET attempts=attempts+1, last_error=? WHERE client_msg_id=?`,
		errMsg, clientMsgID)
	return err
}

// Sender is the subset of messaging.Engine used by Flush.
type Sender interface {
	Send(ctx context.Context, toNoorID string, plaintext []byte) (int, error)
	SendGroupText(ctx context.Context, gid, text string) (int, error)
}

// Flush tries to send every pending item. Successful items are removed.
// Network errors stop the loop so the next reconnect can retry.
func (o *Outbox) Flush(ctx context.Context, s Sender) (sent int, err error) {
	items, err := o.List(ctx, 100)
	if err != nil {
		return 0, err
	}
	for _, it := range items {
		var n int
		var sendErr error
		if it.GroupID != "" {
			// Group path currently assumes UTF-8 text; binary attachments use private Send.
			n, sendErr = s.SendGroupText(ctx, it.GroupID, string(it.Plaintext))
		} else {
			n, sendErr = s.Send(ctx, it.ToNoorID, it.Plaintext)
		}
		if sendErr != nil {
			_ = o.MarkAttempt(ctx, it.ClientMsgID, sendErr.Error())
			// Transient network errors: stop and retry later.
			if isTransient(sendErr) {
				return sent, sendErr
			}
			// Permanent (e.g. no devices): leave in queue for manual inspection.
			continue
		}
		if n > 0 {
			if err := o.Remove(ctx, it.ClientMsgID); err != nil {
				return sent, err
			}
			sent++
		}
	}
	return sent, nil
}

func isTransient(err error) bool {
	if err == nil {
		return false
	}
	// Heuristic: context and common network strings.
	s := err.Error()
	return containsAny(s, "timeout", "connection refused", "network is unreachable",
		"temporary failure", "i/o timeout", "context deadline", "EOF")
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if len(sub) > 0 && (len(s) >= len(sub)) {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}

// Now is overridable for tests.
var Now = time.Now
