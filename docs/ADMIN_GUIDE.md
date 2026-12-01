# NOOR SHOOR Admin Guide

## Promote admin

On Hub DB:

```sql
UPDATE users SET role='super_admin' WHERE username='alice';
```

## API (Bearer session token)

- `GET /v1/admin/status`
- `GET /v1/admin/users`
- `POST /v1/admin/users/{noor_id}/disable` `{"disabled":true}`
- `GET /v1/admin/devices`
- `POST /v1/admin/devices/{id}/revoke`
- `GET /v1/admin/audit`
- `POST /v1/admin/updates/deploy` (signed manifest JSON)
- `POST /v1/admin/updates/rollback`
- `GET /v1/admin/updates/history`

## Storage node

Configure Hub public key for token verification. Only Hub-signed put/get tokens accepted.

## Updates

Sign manifests with `internal/updater.SignManifest`. Clients must `VerifyManifest` + checksum before install. Unsigned binaries must not be installed.
