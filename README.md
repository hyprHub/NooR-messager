# NOOR — Decentralized Peer-to-Peer Encrypted Terminal Messenger

**Version:** 1.0.0  
**Language:** Go (CGO-free, pure-Go SQLite via `modernc.org/sqlite`)  
**Interface:** Native Terminal TUI (Bubble Tea + Lipgloss)  
**Network:** Decentralized P2P (`go-libp2p` with Noise/TLS, QUIC/TCP, mDNS, Kademlia DHT, AutoNAT, Hole Punching, Circuit Relay v2)

NOOR is a unified, decentralized, end-to-end encrypted peer-to-peer terminal messenger for Linux and Windows. Every node is simultaneously a client, server, and optional encrypted store-and-forward relay — with **no mandatory central server**.

---

## Key Features

- **Unified Executable (`noor` / `noor.exe`):** One binary for the TUI, background P2P node (`--daemon`), and service management (`install`, `uninstall`, `start`, `stop`, `restart`, `status`, `logs`).
- **Decentralized Discovery & Transport:** mDNS (LAN), Kademlia DHT, configurable bootstrap peers, QUIC/TCP with Noise & TLS 1.3 transport encryption, AutoNAT, DCUtR hole punching, and encrypted relay fallback.
- **Hybrid Offline Messaging:** Direct P2P delivery when online, automatic fallback to encrypted store-and-forward relay peers (ciphertext-only, TTL, hop limit, per-peer quotas, deduplication), and persistent local outbox across restarts.
- **End-to-End Encryption & Auth:** Ed25519 user & per-device identities (`DeviceCertificate`), X25519 ephemeral-static ECDH + HKDF-SHA256 + XChaCha20-Poly1305 authenticated encryption, replay protection, and Argon2id / OS Keystore (`secret-tool` on Linux, DPAPI on Windows) private key protection.
- **Event-Based Sync:** Immutable signed events (`MessageCreated`, `MessageEdited`, `MessageDeleted`, `ReactionAdded`, `ReactionRemoved`, `MemberAdded`, `MemberRemoved`, `ConversationUpdated`, `DeviceAdded`, `DeviceRevoked`) with Lamport + per-device sequence ordering.
- **Pure-Go Cross-Compilation:** Zero CGO dependencies (`CGO_ENABLED=0`) for `linux/amd64`, `linux/arm64`, `windows/amd64`, and `windows/arm64`.

---

## Quick Start

### Build from Source

```bash
make check       # gofmt, go vet, go test ./..., go test -race ./...
make build       # builds bin/noor
./scripts/build.sh  # builds linux/amd64, linux/arm64, windows/amd64, windows/arm64 + SHA256SUMS
```

### Run

```bash
./bin/noor --check       # initialize/verify local encrypted node
./bin/noor               # launch 15-screen TUI
```

### Background Service & Autostart

```bash
./bin/noor install       # install systemd user service (Linux) or Task Scheduler job (Windows)
./bin/noor start         # start background node
./bin/noor status        # check node & peer status via authenticated local IPC
./bin/noor logs          # view recent redacted node logs
./bin/noor stop          # gracefully stop background node
./bin/noor restart       # restart background node
./bin/noor uninstall     # stop and remove autostart service
```

### Backup & Restore

```bash
./bin/noor --backup "$HOME/noor-backup.zip" --backup-pass
./bin/noor --restore "$HOME/noor-backup.zip" --restore-pass --data-dir "$HOME/noor-restored"
```

---

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Network Protocol](docs/PROTOCOL.md)
- [Cryptography](docs/CRYPTO.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Installation & Autostart](docs/INSTALLATION.md)
- [Testing & Verification](docs/TESTING.md)
- [Audit Report](AUDIT_REPORT.md)
