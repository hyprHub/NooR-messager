# NOOR Repository Audit Report (Phase 0)

**Date:** 2026-12-01  
**Branch:** `p2p-v1` (branched from `main`)  
**Go Toolchain:** `go1.27.4-X:nodwarf5 linux/amd64`

---

## 1. Existing Architecture Summary

The existing repository (`v0.14.0` per `PHASE_STATUS.md`) implements a **centralized client-server Hub + Storage** architecture:
- `cmd/noor`: TUI client + local encrypted SQLite vault (`internal/store`, `internal/terminal`).
- `cmd/noor-server`: Centralized HTTP Hub server (`internal/server`).
- `cmd/noor-storage`: Centralized chunked storage node (`internal/storage`).

## 2. Build & Test Status Before Changes

Running `go test ./...` and `go vet ./...` on `main` produced:
- **Passing packages:** `internal/auth`, `internal/crypto`, `internal/database`, `internal/hubbridge`, `internal/identity`, `internal/protocol`, `internal/storage`, `internal/store`, `internal/sync`, `internal/transfer`, `internal/updater`, `tests`.
- **Failing packages:**
  - `internal/server`: `internal/server/server.go:111:55: s.issueStorageToken undefined`, `s.storagePubKey undefined`.
  - `cmd/noor-server`, `internal/client`, `internal/messaging`: fail to build due to `internal/server` compile error.
- **CGO warnings:** `github.com/mattn/go-sqlite3` emits `-Wdiscarded-qualifiers` in `sqlite3-binding.c` and requires CGO/GCC/MinGW-w64 for cross-compilation.

## 3. Architecture & Security Gaps vs. Master Requirements

1. **Centralized vs. Decentralized P2P:**
   - Current design relies on `noor-server` (Hub) and `noor-storage` (separate binaries).
   - Requirement: One unified `noor` / `noor.exe` binary where every node is simultaneously client, server, and relay; no mandatory central server.
2. **Networking & Discovery:**
   - Missing mDNS local discovery, Kademlia DHT, configurable bootstrap peers, NAT traversal / hole punching, STUN/ICE or relay fallback, peer reputation, and versioned P2P wire protocol.
3. **Hybrid Offline Messaging & Relay:**
   - Missing encrypted peer relay queue (TTL, hop limit, max size, per-peer quotas, deduplication, rate limiting, acknowledgements).
4. **Event-Based Messaging & Multi-Device Sync:**
   - Current `messages` table stores mutable rows without event sourcing, per-device sequence numbers, causal ordering, or conflict detection.
   - Missing 10 required event types (`MessageCreated`, `MessageEdited`, `MessageDeleted`, `ReactionAdded`, `ReactionRemoved`, `MemberAdded`, `MemberRemoved`, `ConversationUpdated`, `DeviceAdded`, `DeviceRevoked`).
5. **Private Key Protection:**
   - `master.key` and identity keys are stored as raw files on disk without OS keyring (Linux Secret Service) or Windows DPAPI protection, or Argon2id passphrase wrapping.
6. **Background Daemon & IPC:**
   - Missing unified subcommands (`install`, `uninstall`, `start`, `stop`, `restart`, `status`, `logs`, bare `noor`), systemd user service (Linux), scheduled/service startup (Windows), and authenticated local IPC between TUI and node.
7. **TUI Completeness:**
   - `internal/terminal/app.go` is a synchronous local-only menu with 11 entries. Missing 15 required screens, async IPC/network state, search, pagination, reactions, edit/delete, peer network, relay status, queue status, diagnostics.
8. **Cross-Platform SQLite:**
   - `mattn/go-sqlite3` requires CGO; switching to pure-Go `modernc.org/sqlite` enables zero-CGO builds for `linux/amd64`, `linux/arm64`, `windows/amd64`, and `windows/arm64`.

## 4. Reusable Components Preserved

- `internal/crypto` (`cryptobox.Encrypt`/`Decrypt` with XChaCha20-Poly1305)
- `internal/auth` (Argon2id password hashing and constant-time verification)
- `internal/identity` (Ed25519 + X25519 identity, fingerprint, device proofs)
- `internal/protocol` (X3DH + Double Ratchet with session serialization and tests)
- `internal/database` (checksum-verified embedded SQL migrations)
- `internal/transfer` (chunked XChaCha20-Poly1305 file transfer)

## 5. Migration Plan

1. **Phase 1 (Foundation):** Pure-Go SQLite (`modernc.org/sqlite`), unified `cmd/noor` subcommands, config, structured logging, lifecycle (`context.Context`), new P2P/event schema migrations.
2. **Phase 2 (Identity & Security):** User & per-device identities, device authorization/revocation, Argon2id + XChaCha20-Poly1305 keystore with Linux/Windows platform integration (`keystore_linux.go`, `keystore_windows.go`), security manager & audit log.
3. **Phase 3 (P2P Network):** `go-libp2p` host (Noise/TLS, QUIC/TCP, mDNS, Kademlia DHT, AutoNAT, Circuit Relay v2 / DCUtR hole punching), versioned length-prefixed wire protocol, peer reputation, backoff/reconnect.
4. **Phase 4 & 5 (Secure Messaging, Offline Queue & Relay):** Signed encrypted envelopes (X3DH + Double Ratchet + Ed25519), replay protection, deduplication, persistent outbox/inbox, encrypted store-and-forward relay with TTL/quotas/hop-limits/ACKs.
5. **Phase 6 (Event Model & Multi-Device Sync):** Event log, causal ordering, device sequence numbers, conflict detection, missing-event recovery.
6. **Phase 7 (TUI):** Bubble Tea + Bubbles + Lipgloss 15-screen async TUI connected via authenticated local IPC.
7. **Phase 8 (Background Service & Autostart):** Linux `systemd --user` + Windows Task Scheduler/service, authenticated local IPC, `install`/`uninstall`/`start`/`stop`/`restart`/`status`/`logs`.
8. **Phase 9 & 10 (Hardening & Release):** Race tests, fuzz tests, multi-node integration & stress tests, cross-platform builds (`linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64`), full documentation & checksums.
