-- Phase 1/9: Decentralized P2P Node, Event-Sourcing, Multi-Device Sync, and Relay Schema

CREATE TABLE IF NOT EXISTS identities (
    noor_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL DEFAULT '',
    signing_pub BLOB NOT NULL,
    exchange_pub BLOB NOT NULL,
    peer_id TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    rotated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS p2p_devices (
    device_id TEXT PRIMARY KEY,
    noor_id TEXT NOT NULL,
    device_name TEXT NOT NULL,
    peer_id TEXT NOT NULL DEFAULT '',
    signing_pub BLOB NOT NULL,
    exchange_pub BLOB NOT NULL,
    authorized_by TEXT NOT NULL DEFAULT '',
    auth_signature BLOB,
    is_local INTEGER NOT NULL DEFAULT 0,
    revoked INTEGER NOT NULL DEFAULT 0,
    revoked_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p2p_devices_noor ON p2p_devices(noor_id, revoked);

CREATE TABLE IF NOT EXISTS p2p_contacts (
    noor_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    signing_pub BLOB,
    exchange_pub BLOB,
    peer_id TEXT NOT NULL DEFAULT '',
    verified INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS p2p_conversations (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('direct','group')),
    title TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p2p_conv_updated ON p2p_conversations(updated_at DESC);

CREATE TABLE IF NOT EXISTS conversation_members (
    conversation_id TEXT NOT NULL REFERENCES p2p_conversations(id) ON DELETE CASCADE,
    noor_id TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member' CHECK(role IN ('owner','admin','member')),
    added_at INTEGER NOT NULL,
    removed_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (conversation_id, noor_id)
);

CREATE TABLE IF NOT EXISTS message_events (
    event_id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES p2p_conversations(id) ON DELETE CASCADE,
    author_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    device_seq INTEGER NOT NULL,
    lamport_ts INTEGER NOT NULL,
    wall_ts INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    target_event_id TEXT NOT NULL DEFAULT '',
    payload_nonce BLOB NOT NULL,
    payload_ciphertext BLOB NOT NULL,
    protocol_version INTEGER NOT NULL DEFAULT 1,
    signature BLOB NOT NULL,
    received_at INTEGER NOT NULL,
    UNIQUE(device_id, device_seq)
);
CREATE INDEX IF NOT EXISTS idx_events_conv_order ON message_events(conversation_id, lamport_ts, wall_ts, event_id);
CREATE INDEX IF NOT EXISTS idx_events_author ON message_events(author_id, device_id, device_seq);

CREATE TABLE IF NOT EXISTS p2p_messages (
    message_id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES p2p_conversations(id) ON DELETE CASCADE,
    author_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    lamport_ts INTEGER NOT NULL,
    wall_ts INTEGER NOT NULL,
    body_nonce BLOB NOT NULL,
    body_ciphertext BLOB NOT NULL,
    edited INTEGER NOT NULL DEFAULT 0,
    deleted INTEGER NOT NULL DEFAULT 0,
    reactions_json TEXT NOT NULL DEFAULT '{}',
    delivery_status TEXT NOT NULL DEFAULT 'queued' CHECK(delivery_status IN ('queued','relayed','delivered','read','failed','expired')),
    status_reason TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_p2p_messages_conv ON p2p_messages(conversation_id, lamport_ts DESC, wall_ts DESC);

CREATE TABLE IF NOT EXISTS outbox (
    message_id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    recipient_device_id TEXT NOT NULL DEFAULT '',
    envelope_bytes BLOB NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','relayed','delivered','read','failed','expired')),
    retry_count INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_outbox_retry ON outbox(status, next_retry_at);

CREATE TABLE IF NOT EXISTS inbox (
    message_id TEXT PRIMARY KEY,
    sender_id TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inbox_expires ON inbox(expires_at);

CREATE TABLE IF NOT EXISTS relay_queue (
    message_id TEXT PRIMARY KEY,
    sender_id TEXT NOT NULL,
    recipient_routing_id TEXT NOT NULL,
    envelope_bytes BLOB NOT NULL,
    size_bytes INTEGER NOT NULL,
    hop_count INTEGER NOT NULL DEFAULT 0,
    protocol_version INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_relay_recipient ON relay_queue(recipient_routing_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_relay_expires ON relay_queue(expires_at);

CREATE TABLE IF NOT EXISTS delivery_receipts (
    message_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('relayed','delivered','read')),
    signature BLOB NOT NULL,
    timestamp INTEGER NOT NULL,
    PRIMARY KEY (message_id, recipient_id, device_id, status)
);

CREATE TABLE IF NOT EXISTS peer_registry (
    peer_id TEXT PRIMARY KEY,
    noor_id TEXT NOT NULL DEFAULT '',
    device_id TEXT NOT NULL DEFAULT '',
    signing_pub BLOB,
    exchange_pub BLOB,
    reputation INTEGER NOT NULL DEFAULT 100,
    is_relay INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    last_seen INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS peer_addresses (
    peer_id TEXT NOT NULL REFERENCES peer_registry(peer_id) ON DELETE CASCADE,
    multiaddr TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'manual',
    last_success INTEGER NOT NULL DEFAULT 0,
    fail_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (peer_id, multiaddr)
);

CREATE TABLE IF NOT EXISTS sync_state (
    peer_device_id TEXT NOT NULL,
    conversation_id TEXT NOT NULL,
    last_seq INTEGER NOT NULL DEFAULT 0,
    last_lamport_ts INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (peer_device_id, conversation_id)
);

CREATE TABLE IF NOT EXISTS key_metadata (
    key_id TEXT PRIMARY KEY,
    key_type TEXT NOT NULL,
    purpose TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    rotated_at INTEGER NOT NULL DEFAULT 0,
    revoked_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    actor_id TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_log_time ON audit_log(created_at DESC);
