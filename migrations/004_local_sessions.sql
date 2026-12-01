-- Phase 4: mahalliy shifrlangan sessiyalar va prekey'lar (kalit: store master key).
CREATE TABLE local_sessions (
 peer TEXT PRIMARY KEY,
 nonce BLOB NOT NULL,
 blob BLOB NOT NULL,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE local_prekeys (
 id INTEGER PRIMARY KEY CHECK (id = 1),
 nonce BLOB NOT NULL,
 blob BLOB NOT NULL
);
