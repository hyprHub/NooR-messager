# Changelog

## v1.0.0 — Decentralized P2P Release (2026-12-01)

- Replaced legacy centralized Hub/Storage architecture with a single unified decentralized `noor` / `noor.exe` binary.
- Switched SQLite driver to pure-Go `modernc.org/sqlite` (zero CGO) for `linux/amd64`, `linux/arm64`, `windows/amd64`, and `windows/arm64`.
- Implemented `go-libp2p` P2P host with Noise/TLS 1.3, QUIC/TCP, mDNS, Kademlia DHT, AutoNAT, Hole Punching, and Circuit Relay v2.
- Implemented signed E2EE envelopes (X25519 + HKDF-SHA256 + XChaCha20-Poly1305 + Ed25519), per-device certificates, and Argon2id + OS keyring / DPAPI keystore protection.
- Implemented hybrid offline messaging (local outbox + encrypted peer relay + direct P2P) and event-based synchronization (`009_p2p_node.sql`).
- Implemented 15-screen async Bubble Tea TUI, authenticated local IPC, and Linux `systemd --user` / Windows Task Scheduler background service management.
