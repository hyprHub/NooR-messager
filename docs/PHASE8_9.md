# Phase 8 — Hub ↔ Storage integration

## Done

- Hub holds a long-term Ed25519 **StorageTokenKey** (generated on first start, persisted next to the DB as `storage_token.key`).
- `POST /v1/storage/tokens` — authenticated devices request `put` or `get` capability tokens.
  - **put**: any approved device; subject = requester NOOR ID (becomes blob owner on Storage).
  - **get**: requires `owner_noor_id`; Hub checks `canReach` (self / accepted contact / shared group).
- `GET /v1/storage/pubkey` — returns Hub public key (hex) for Storage node configuration.
- Client: `Client.RequestStorageToken(ctx, fileID, scope, ownerNoorID)`.
- Tokens are short-lived (default 1 h), scoped to one file ID and one scope; Storage verifies with Hub public key only.
- Tests: `TestStorageTokenPutAndGet` covers put, permission denial, contact path, invalid ID, pubkey.

## Still not wired (later phases)

- TUI file-send UI and automatic Attachment embedding in E2EE messages.
- Local `attachments` metadata table and progress UI.
- Multi-node Storage, GC of abandoned uploads, per-subject rate limits on Hub token issuance.

# Phase 9 — Offline mode (client outbox)

## Done

- Migration `006_offline_outbox.sql`: durable local queue of plaintexts the client could not send.
- `internal/sync.Outbox`: Enqueue, List, Remove, MarkAttempt, Flush.
- Flush stops on transient network errors so a later reconnect retries; permanent failures leave the item for inspection.
- Unit tests for enqueue/flush and transient stop.

## Server side (already existed since Phase 4)

- `offline_queue` table + fan-out delivery when the recipient device next fetches.

## Limits

- Group outbox currently treats payload as text (`SendGroupText`); binary attachments should use private-chat path or a future binary group API.
- No automatic background reconnect loop yet (TUI / daemon integration in Phase 11).
- Conflict resolution for concurrent multi-device edits is still minimal (client_msg_id dedup only).
