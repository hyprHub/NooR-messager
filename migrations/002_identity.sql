-- Phase 2: public NOOR IDs, per-device keys, device-bound sessions.
ALTER TABLE users ADD COLUMN noor_id TEXT;
UPDATE users SET noor_id = printf('NOOR-%06d', id) WHERE noor_id IS NULL;
CREATE UNIQUE INDEX idx_users_noor_id ON users(noor_id);
ALTER TABLE devices ADD COLUMN last_seen_at TEXT;
CREATE UNIQUE INDEX idx_devices_user_signing_key ON devices(user_id, signing_public_key);
ALTER TABLE sessions ADD COLUMN device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE;
CREATE INDEX idx_sessions_expires ON sessions(expires_at);
