# Phase 12 — SHOOR Admin & signed updates

## SHOOR Admin API (role = super_admin)

| Method | Path | Description |
|--------|------|-------------|
| GET | /v1/admin/users | List users |
| POST | /v1/admin/users/{noor_id}/disable | Enable/disable account (kills sessions) |
| GET | /v1/admin/devices | List devices (optional ?noor_id=) |
| POST | /v1/admin/devices/{id}/revoke | Revoke device + sessions + queue |
| GET | /v1/admin/audit | Audit log |
| GET | /v1/admin/status | Counts: users, devices, sessions, queue, groups |

- `/v1/me` returns `role`.
- All admin actions write `audit_logs`.
- SHOOR **cannot** read E2EE plaintext; only account/device metadata.

## Signed updates

- `internal/updater`: SignManifest / VerifyManifest / VerifyBinary / InstallVerified
- Domain separation: `NOOR-UPDATE-v1\0` || version || platform || sha256
- Hub registry: `app_updates` table
- GET `/v1/updates/{platform}` — authenticated clients
- POST `/v1/admin/updates/deploy` — verified signed manifest
- POST `/v1/admin/updates/rollback`
- GET `/v1/admin/updates/history`
- Unsigned binaries are never installed (`InstallVerified`).

# Phase 13 — Test, audit, release

## Automated checks (required)

```
gofmt -l .
go vet ./...
go test ./...
go test -race ./internal/...
go build ./cmd/noor ./cmd/noor-server ./cmd/noor-storage
```

## Security notes (threat model summary)

- **In scope**: Hub compromise must not reveal E2EE message bodies or file keys; Storage sees only ciphertext + capability tokens; client vault key never leaves the device except inside password-protected backups.
- **Trust**: Device identity keys local; Hub signs storage tokens and update manifests; Argon2id passwords; TLS recommended for non-loopback.
- **Not a full audit**: No external pen-test; MLS not implemented for groups (pairwise ratchet fan-out); TUI Hub session still partial.

## Release checklist

1. `make check` green on Linux
2. Build Linux + Windows storage binary
3. Tag version in CHANGELOG.md
4. Produce signed update manifests for each platform
5. Archive source without production keys / certs
6. Document known limits in PHASE_STATUS.md
