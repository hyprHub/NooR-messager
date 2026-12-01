# Changelog

## 0.14.0 — Phase 14/15

### Added
- Hub session persistence and `internal/hubbridge`
- Audit log IP/User-Agent; register/login audit events
- Architecture, threat model, user and admin guides
- Windows client/server binaries in release builds

# Changelog

## 0.12.0 — Phase 12/13

### Added
- SHOOR admin API: users, devices, disable, revoke, audit log, status
- Signed update system (`internal/updater` + Hub registry endpoints)
- Migration `007_admin_audit.sql` (audit_logs, app_updates)
- Admin integration tests and updater unit tests
- Phase 12/13 documentation and release checklist

### Security
- Admin actions audited
- Update manifests must verify Ed25519 before deploy/install
- Disabled users lose sessions immediately

## 0.10.0 — Phase 10/11
- Password-protected backups (Argon2id + XChaCha20-Poly1305)
- MANIFEST.sha256 integrity
- Expanded TUI (Dashboard, Backup, Help, Files)

## 0.9.0 — Phase 8/9
- Hub storage capability tokens
- Client offline outbox

## 0.8.0 — Phase 7
- Chunked encrypted file transfer + Storage node
