-- Phase 4: prekeys publication and encrypted-envelope delivery queue.
-- Hub faqat shifrlangan baytlarni saqlaydi; xabar mazmunini bilmaydi.
CREATE TABLE signed_prekeys (
 device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 key_id INTEGER NOT NULL,
 public_key BLOB NOT NULL,
 signature BLOB NOT NULL,
 updated_at TEXT NOT NULL
);
CREATE TABLE one_time_prekeys (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 key_id INTEGER NOT NULL,
 public_key BLOB NOT NULL,
 UNIQUE(device_id, key_id)
);
CREATE TABLE offline_queue (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 recipient_device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 sender_noor_id TEXT NOT NULL,
 sender_device_id INTEGER NOT NULL,
 client_msg_id TEXT NOT NULL,
 payload BLOB NOT NULL,
 created_at TEXT NOT NULL,
 UNIQUE(recipient_device_id, sender_device_id, client_msg_id)
);
CREATE INDEX idx_offline_queue_recipient ON offline_queue(recipient_device_id, id);
