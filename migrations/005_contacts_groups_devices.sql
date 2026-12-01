-- Phase 5-6: kontaktlar, guruhlar, qurilmani tasdiqlash.
ALTER TABLE devices ADD COLUMN approved INTEGER NOT NULL DEFAULT 1;
ALTER TABLE offline_queue ADD COLUMN group_id TEXT NOT NULL DEFAULT '';
CREATE TABLE hub_contacts (
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 peer_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 status TEXT NOT NULL CHECK (status IN ('pending_out','pending_in','accepted','blocked')),
 created_at TEXT NOT NULL,
 PRIMARY KEY (user_id, peer_user_id)
);
CREATE TABLE hub_groups (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 group_id TEXT NOT NULL UNIQUE,
 name TEXT NOT NULL,
 created_by INTEGER NOT NULL REFERENCES users(id),
 epoch INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL
);
CREATE TABLE hub_group_members (
 group_pk INTEGER NOT NULL REFERENCES hub_groups(id) ON DELETE CASCADE,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 role TEXT NOT NULL CHECK (role IN ('admin','member')),
 added_at TEXT NOT NULL,
 PRIMARY KEY (group_pk, user_id)
);
CREATE INDEX idx_hub_group_members_user ON hub_group_members(user_id);
