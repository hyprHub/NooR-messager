# NOOR — Secure Terminal Workspace

**Version:** 0.2.0  
**Language:** Go 1.23+  
**Interface:** terminal-only TUI (Bubble Tea)  
**Storage:** SQLite + private local vault

NOOR is being developed as a terminal-first messenger. This `v0.2.0` build turns the previously decorative menu into a usable **local encrypted workspace**: contacts, private/group conversation journals, encrypted local files, device identity information, security status, profile settings, and backup/restore all have working local actions.

> **Important scope notice:** this build is not yet an online messenger. Private and group conversations are local journals; messages are not delivered to another person or device. Contacts are entered manually. File import/export encrypts files in the local vault; it does not transmit them. Network authentication exists in the separate server foundation, but the TUI is not yet connected to it. Network E2EE, remote delivery, real multi-device enrollment, and group key distribution are not implemented. Do not use this build to exchange sensitive messages with another person.

## Working features in v0.2.0

- **Private messages:** create a local conversation for a saved contact, write and read persistent messages.
- **Group conversations:** create local group journals and store messages in them.
- **Contacts:** add a contact by NOOR ID and display name, list contacts, start a private journal, delete contacts.
- **File transfer / local vault:** import files (up to 100 MiB) into encrypted storage, export with integrity verification, delete stored files.
- **Devices:** view this installation's device identity and rename the local device record.
- **Security:** inspect the local encryption and identity status, including an explicit notice that network E2EE is not implemented.
- **Settings:** change the local display name and save a server URL for future network integration.
- **Backup / restore:** create a consistent vault backup and restore into a new/empty data directory.
- **Local identity:** a persistent Ed25519 signing identity and X25519 exchange identity are created on first run; the NOOR ID is derived from the signing public-key fingerprint.

## Local data protection

The local vault uses XChaCha20-Poly1305 to encrypt message bodies and imported file contents before writing them to SQLite/files. The 32-byte local master key is stored separately as `master.key`; the data directory is created with mode `0700`, and the key, identity file, and database are set to mode `0600` on Linux.

This is **encryption at rest for this local installation**, not end-to-end encryption between users. Anyone who obtains both the vault backup/database and its master key can decrypt that local data. Keep backups private and store them in a secure location. Losing `master.key` means the encrypted local messages/files cannot be recovered.

## Requirements (Arch Linux)

```bash
sudo pacman -S --needed go gcc sqlite git
```

The SQLite driver uses CGO, so GCC is required on Linux.

## Build and test

```bash
go mod tidy
go test ./...
go vet ./...
./scripts/build.sh
```

Run the local UI:

```bash
./bin/noor
```

By default, NOOR stores data in `$XDG_DATA_HOME/noor`, or `~/.local/share/noor` when `XDG_DATA_HOME` is unset. Override it with:

```bash
./bin/noor --data-dir ./noor-test-data
```

Check/init a vault without opening the TUI:

```bash
./bin/noor --check
./bin/noor --version
```

## Backup and restore

Create a backup (the destination must not already exist):

```bash
./bin/noor --backup "$HOME/noor-backup.zip"
```

Restore into a new or empty directory:

```bash
./bin/noor --restore "$HOME/noor-backup.zip" --data-dir "$HOME/.local/share/noor-restored"
```

The backup contains the database, local master key, identity, and encrypted files. Treat it as sensitive; it is not password-wrapped.

## TUI controls

- `↑ / ↓` or `j / k`: move through menu/list
- `Enter`: open the selected item; in a chat, start writing a message
- `n`: new private conversation or group (on the respective page)
- `a`: add a contact (`NOOR-ID|Display name`)
- `d`: delete selected contact/file
- `i`: import a file into the encrypted local vault
- `e`: export the selected file (does not overwrite an existing destination)
- `p`: change local profile name
- `s`: save a server URL for future integration
- `r`: rename this device record
- `Esc`: go back/cancel
- `q`: go back or exit from the main menu

## Server foundation (separate process)

The existing server foundation provides `GET /healthz`, `POST /v1/register`, and `POST /v1/login`. It is not yet connected to the TUI and does not provide message delivery. Run it for local development only:

```bash
go run ./cmd/noor-server
```

The default server binds to `127.0.0.1:7777` with TLS disabled. Do not expose this development listener to the public internet.

## Platform builds

Linux build:

```bash
./scripts/build.sh
```

Windows cross-build from Arch requires a MinGW-w64 compiler because the SQLite driver uses CGO:

```bash
sudo pacman -S --needed mingw-w64-gcc
BUILD_WINDOWS=1 ./scripts/build.sh
```

## Development status

See [`PHASE_STATUS.md`](PHASE_STATUS.md) for the verified scope and remaining work. Uzbek usage instructions: [`docs/QUICKSTART-UZ.md`](docs/QUICKSTART-UZ.md). A feature is not considered production-ready until its online behavior, failure modes, interoperability, and security properties have been implemented and tested.

## File transfer and Storage node (Phase 7, partial)

Encrypted chunked transfer with resume lives in `internal/transfer`; the Storage node is `cmd/noor-storage`
(`noor-storage --listen 127.0.0.1:8444 --data ./data --hub-pub <hex Ed25519 public key>`; add `--tls-cert/--tls-key`
for any non-loopback address). The Hub does not issue storage tokens yet and the TUI is not wired to transfers.
See `docs/TRANSFER.md` and `PHASE_STATUS.md` for exactly what is and is not verified.


## SHOOR admin

Promote a user in the Hub DB:

```sql
UPDATE users SET role='super_admin' WHERE username='alice';
```

Then call admin endpoints with that user's session token (see `docs/PHASE12_13.md`).

## Updates

Release tooling signs a manifest with the Hub update key; clients verify before install:

```
internal/updater.InstallVerified(pub, manifest, downloadedPath, installPath)
```
