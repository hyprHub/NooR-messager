-- Phase 9: client-side outbox for messages queued while offline.
-- server offline_queue already holds undelivered envelopes for recipients;
-- this table holds messages the local client could not yet send.
CREATE TABLE IF NOT EXISTS offline_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_msg_id TEXT NOT NULL UNIQUE,
  to_noor_id TEXT NOT NULL,
  group_id TEXT NOT NULL DEFAULT '',
  plaintext BLOB NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_offline_outbox_created ON offline_outbox(created_at);
