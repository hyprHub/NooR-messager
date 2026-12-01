# NOOR Architecture

## Components

```
┌─────────────┐     TLS 1.3      ┌─────────────┐     token+TLS    ┌──────────────┐
│ NOOR Client │ ◄──────────────► │  NOOR Hub   │ ◄──────────────► │ NOOR Storage │
│  (TUI/CLI)  │   E2EE payloads  │  (metadata) │   ciphertext     │  (blobs)     │
└─────────────┘                  └─────────────┘                  └──────────────┘
       │                                │
       │ SQLite WAL                     │ SQLite WAL
       ▼                                ▼
  local vault                      users/devices/queue
```

## Trust boundaries

- **Client vault**: master.key, identity (Ed25519/X25519), encrypted sessions, messages, files.
- **Hub**: accounts, devices, prekeys (public), encrypted envelopes, social graph, audit_logs. Never plaintext E2EE bodies.
- **Storage**: capability-token gated ciphertext chunks only; Hub public key for token verify.

## Crypto

- Passwords: Argon2id
- Identity: Ed25519 signing, X25519 exchange
- Session: X3DH + Double Ratchet (`internal/protocol`), AEAD XChaCha20-Poly1305
- Files: per-file key, chunk AEAD, manifest hashes; key delivered inside E2EE message
- Backups: optional Argon2id + XChaCha20-Poly1305 wrap + MANIFEST.sha256
- Updates: Ed25519 signed manifests (`internal/updater`)

## Packages (selected)

| Package | Role |
|---------|------|
| `cmd/noor` | Client CLI + TUI entry |
| `cmd/noor-server` | Hub |
| `cmd/noor-storage` | Storage node |
| `internal/protocol` | X3DH / Double Ratchet |
| `internal/messaging` | Fan-out engine |
| `internal/transfer` | Chunked file transfer |
| `internal/storage` | Blob store + tokens |
| `internal/server` | Hub HTTP API + SHOOR admin |
| `internal/hubbridge` | Client↔Hub session bridge |
| `internal/sync` | Offline outbox |
| `internal/updater` | Signed updates |
| `internal/terminal` | Bubble Tea TUI |

## Data flow (message)

1. Client encrypts with peer session (ratchet).
2. Hub stores opaque envelope on `offline_queue` per recipient device.
3. Recipient fetches, decrypts, acks.
4. Hub never sees plaintext.
