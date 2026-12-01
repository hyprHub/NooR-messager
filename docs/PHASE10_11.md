# Phase 10 — Backup & recovery

## Done

- Existing plain backup (`BackupTo` / `RestoreFrom`): VACUUM INTO snapshot, zip with DB + master.key + identity + encrypted files; safe path checks; refuse non-empty restore target.
- **Password-protected backup** (`BackupToProtected` / `RestoreFromProtected`):
  - Format: `NOORBAK1` || salt(16) || nonce(24) || ciphertext
  - KDF: Argon2id (64 MiB, t=3, p=2) → 32-byte key
  - AEAD: XChaCha20-Poly1305, AAD = `NOOR-BACKUP-v1`
  - Passphrase minimum 12 characters
- **Integrity**: `MANIFEST.sha256` listing SHA-256 of every zip entry; verified on restore (plain and protected).
- CLI:
  - `noor -backup PATH` (plain)
  - `noor -backup PATH -backup-pass` (prompt passphrase)
  - `noor -restore PATH`
  - `noor -restore PATH -restore-pass`
- Tests: `TestProtectedBackupRoundTrip`, short passphrase rejection, existing plain round-trip.

## Limits

- Protected backup encrypts the whole zip (not per-file independent encryption beyond vault crypto).
- No incremental / differential backups yet.
- TUI Backup section documents CLI; interactive path creates unprotected archive only.

# Phase 11 — TUI interface

## Done

- Expanded main menu: Dashboard, Private messages, Groups, Contacts, Files, Devices, Security, Backup, Settings, Help, Exit.
- Dashboard: profile, fingerprint, Hub URL, counts, data path.
- Security / Backup / Help informational screens with accurate status.
- Keyboard: ↑↓/jk, Enter, Esc, Tab (menu), `?` help, `b` backup path, existing a/n/d/i/e/r/p/s shortcuts.
- Local vault operations fully usable from TUI (contacts, chats, files, devices, settings).
- Version banner v0.10.0.

## Still limited

- Online Hub session inside TUI (register/login still CLI: `-register` / `-login`).
- Live message fetch / send over network from TUI (engine exists; not wired to UI loop).
- Search (`/`) placeholder.
- SHOOR Admin dashboard not started (Phase 12).
