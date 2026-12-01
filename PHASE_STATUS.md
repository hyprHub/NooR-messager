## v0.14.0 — Phase 14/15 Hub bridge + hardening + final docs

- [x] hubbridge + HubSession persistence
- [x] Audit IP/UA + login/register events
- [x] ARCHITECTURE, THREAT_MODEL, USER_GUIDE, ADMIN_GUIDE
- [x] Linux + Windows binaries built in bin/

## v0.12.0 — Phase 12 SHOOR + Phase 13 release

- [x] SHOOR admin API + audit_logs
- [x] Signed updates (updater package + Hub registry)
- [x] Tests for admin and updater
- [x] CHANGELOG, PHASE12_13 docs, release checklist
- [ ] Full external security audit, MLS groups, TUI admin dashboard

# NOOR Development Status

## v0.8.0 — Phase 7 File transfer (qisman: transfer + storage yadrosi)

## v0.10.0 — Phase 10 Backup + Phase 11 TUI

- [x] Password-protected backup (Argon2id + XChaCha20-Poly1305), MANIFEST.sha256 integrity.
- [x] CLI `-backup-pass` / `-restore-pass`.
- [x] TUI menu expanded: Dashboard, Files, Backup, Help; keyboard shortcuts.
- [x] All packages: gofmt, go test ./..., binaries build.
- [ ] TUI live Hub session / network messaging; SHOOR admin (Phase 12).

# NOOR Development Status

## v0.8.0 — Phase 7 File transfer (qisman: transfer + storage yadrosi)

- [x] `internal/transfer`: chunk-based shifrlash (AEAD `cipher.AEAD` orqali; ishlab chiqarishda XChaCha20-Poly1305), manifest, har bir chunk va butun fayl SHA-256 tekshiruvi, parallel yuklash/yuklab olish, progress, qayta urinish, **uzilgan yuklash va yuklab olishni davom ettirish**, nom sanitizatsiyasi, http (loopback'dan boshqa) va redirect rad etiladi.

## v0.9.0 — Phase 8 Hub↔Storage + Phase 9 Offline outbox

- [x] Hub `StorageTokenKey` (Ed25519), persisted `storage_token.key`.
- [x] `POST /v1/storage/tokens` (put/get with canReach for get), `GET /v1/storage/pubkey`.
- [x] Client `RequestStorageToken`.
- [x] Tests for token issuance and permission checks.
- [x] Migration `006_offline_outbox.sql`.
- [x] `internal/sync.Outbox` + unit tests (enqueue, flush, transient stop).
- [ ] TUI wiring, Attachment message type, multi-node Storage, automatic reconnect daemon.

# NOOR Development Status

## v0.8.0 — Phase 7 File transfer (qisman: transfer + storage yadrosi)

- [x] `internal/transfer`: chunk-based shifrlash (AEAD `cipher.AEAD` orqali; ishlab chiqarishda XChaCha20-Poly1305), manifest, har bir chunk va butun fayl SHA-256 tekshiruvi, parallel yuklash/yuklab olish, progress, qayta urinish, **uzilgan yuklash va yuklab olishni davom ettirish**, nom sanitizatsiyasi, http (loopback'dan boshqa) va redirect rad etiladi.
- [x] `internal/storage` + `cmd/noor-storage`: shifrlangan chunklar xizmati; faqat Hub imzolagan Ed25519 capability token; egalik, kvota, hajm cheklovlari, yo'l-hujumlaridan himoya; TLS 1.3, TLSsiz faqat localhost.
- [x] Tekshirildi (Go 1.24.7, Linux): `gofmt -l` toza, `go vet`, `go test` va `go test -race` (faqat `internal/transfer`, `internal/storage`, `tests`) o'tdi; 28 test; ikki fuzz (har biri 15 s, ~0.5M ijro) panic yo'q; stress (12 parallel fayl) va 24 MiB fayl; mutatsiya sinovi (hash tekshiruvini o'chirish testni yiqitdi). `noor-storage` Linux (ELF) va Windows (PE, CGO yo'q) uchun yig'ildi, TLS 1.3 ishlaydi, TLS 1.2 rad etiladi.
- [ ] **Bu muhitda tekshirilMAGAN**: Go module proxy'si (`proxy.golang.org`) bloklangan, shuning uchun `x/crypto`, `go-sqlite3`, `bubbletea` yuklanmadi. Natijada `go build ./...`, `go vet ./...`, `go test ./...` butun loyiha bo'yicha, Phase 1–6 testlari, `internal/transfer/xchacha` (bir qatorli `chacha20poly1305.NewX` o'rami) va `cmd/noor`, `cmd/noor-server` bu bosqichda yurgizilmadi. Phase 7 kodi bularga tegmaydi (faqat Makefile va build.sh'ga `noor-storage` qo'shildi). Tarmoqli muhitda `make check` yurgizing.
- [ ] Hali yo'q: Hub'da token berish (Phase 8), E2EE xabar ichida `Attachment` yetkazish, mahalliy `attachments` jadvali/migratsiya, `cmd/noor` va TUI ulanishi, ko'p-node va backup. Tafsilot: `docs/TRANSFER.md`.

## v0.4.0 — Phase 3 Security (protocol library)

- [x] `internal/protocol`: X3DH (signed + one-time prekeys) and Double Ratchet, XChaCha20-Poly1305, with session serialization.
- [x] Tests: both directions, out-of-order, skipped limit, replay, tamper, forged/swapped prekeys, one-time prekey reuse, serialization, fuzz (20 s, no panic).
- [x] `docs/CRYPTO.md` documents the design and its limits.
- Not done: Hub prekey endpoints, encrypted session storage, wiring into message flow (Phase 4); safety-number UI; MLS groups; independent audit. Do not use for sensitive communication yet.

## v0.3.0 — Phase 2 Identity

- [x] Hub assigns sequential NOOR IDs (`NOOR-000001`) at registration (migration 002).
- [x] Registration and login require a device proof: an Ed25519 signature over a domain-separated message by the device signing key. Login proofs carry a timestamp (±60 s) and cannot be replayed.
- [x] Each device has its own key pair and Hub record; sessions are bound to a device. Revoked devices and disabled users lose access immediately.
- [x] Endpoints: `/v1/register`, `/v1/login`, `/v1/me`, `/v1/logout`, `/v1/devices`. Per-IP rate limit (10/min) on register and login; equal-work login for unknown users.
- [x] Client package and CLI: `noor --server URL --username U --register|--login` (password read without echo). Plain http is refused except on localhost.
- [x] Verified: gofmt, vet, `go test ./...`, `go test -race ./...` pass; real server and client binaries registered and logged in end to end.

Not yet done: TUI login screens (Phase 11), approval of new devices by an existing device and device revocation API (Phase 6), session token persistence on the client, TLS certificate pinning, Windows binary.

The local vault ID (derived from the fingerprint) and the Hub NOOR ID are separate; the Hub ID is stored in the `server_noor_id` setting.

## v0.2.2 — Phase 1 Foundation hardening

- [x] Versioned, embedded SQL migrations (`migrations/*.sql` via `go:embed`), applied one per transaction with SHA-256 checksums in `schema_migrations`.
- [x] Refuses modified-after-applied migrations, version gaps, and databases newer than the binary.
- [x] Legacy v0.2.x databases (no history table) upgrade in place without data loss.
- [x] `Makefile` with `check` (gofmt, vet, test, race), `build`, `build-windows`.

Verified in the build sandbox (Go 1.27.4, Linux/amd64): `gofmt -l` clean, `go vet ./...` clean, `go test ./...` and `go test -race` pass, Linux `noor` and `noor-server` build.

Known gaps found in this phase:

- `go.sum` is not in the archive. Run `go mod tidy` with network access to generate it.
- Windows: `mattn/go-sqlite3` needs cgo, so a Windows `.exe` needs mingw-w64 (`BUILD_WINDOWS=1 ./scripts/build.sh`). A CGO-disabled build compiles but cannot open SQLite at runtime. No Windows binary was verified. Consider a pure-Go driver (modernc.org/sqlite).
- Server schema still lacks receipts, attachments, offline_queue, storage_nodes, audit_logs, groups; these belong to later phases.

## v0.2.0 — Local encrypted workspace

Implemented in source:

- [x] TUI navigation opens real screens for every menu entry.
- [x] SQLite schema for local profile, contacts, conversations, messages, files, devices, and settings.
- [x] Private local conversation journals.
- [x] Local group journals.
- [x] Contact add/list/delete and opening a local private journal.
- [x] XChaCha20-Poly1305 encryption at rest for message bodies and imported file contents.
- [x] File import/export with SHA-256 integrity checks; import limit 100 MiB.
- [x] Local Ed25519/X25519 identity creation and fingerprint display.
- [x] Local device record display and rename.
- [x] Local profile and server URL setting persistence.
- [x] Vault backup/restore primitives and CLI flags.
- [x] Store tests for contacts, conversations, message encryption, file encryption, settings, and backup/restore.

## Not implemented — do not imply otherwise

- [ ] Online registration/login flow from the TUI.
- [ ] Authenticated server API client and session lifecycle in the TUI.
- [ ] Server-side contacts/directory and contact verification.
- [ ] Remote private-message transport, delivery receipts, acknowledgements, and offline queue.
- [ ] Reviewed E2EE protocol with signed prekeys, one-time prekeys, ratchet, forward secrecy, and post-compromise security.
- [ ] Remote group membership and secure group key distribution.
- [ ] Actual multi-device enrollment, key synchronization, and remote device revocation.
- [ ] Network file transfer and hybrid storage replication.
- [ ] Password-wrapped/export-protected backup format.
- [ ] Rate limiting, abuse controls, recovery, operational deployment, and independent security audit.

## Verification constraints

At the time this revision was prepared, Go module downloads could not complete because this execution environment could not resolve `proxy.golang.org`. `gofmt` and shell syntax checks completed, and `go test ./internal/identity ./internal/logging` passed. A complete `go test ./...`, `go vet ./...`, and binary build could not be verified here. Run those commands in a network-enabled Go environment before relying on the build.

## v0.7.0 — Phase 5 Contacts & Groups, Phase 6 Multi-device

- [x] Migratsiya 005: `hub_contacts`, `hub_groups`, `hub_group_members`, `devices.approved`, `offline_queue.group_id`.
- [x] Kontaktlar: NOOR ID bo'yicha qidirish, so'rov (ikki tomonlama so'rov avtomatik qabul), qabul/rad, bloklash, o'chirish. Xabar va prekey olish faqat qabul qilingan kontakt, o'zi yoki umumiy guruh a'zosi uchun; bloklangan tomonga so'rov jimgina "pending" bo'ladi.
- [x] Guruhlar: yaratish (faqat qabul qilingan kontaktlar bilan), a'zo qo'shish/chiqarish, admin tayinlash, chiqib ketish, `epoch` a'zolik o'zgarganda oshadi. Oxirgi admin avval boshqasini tayinlashi shart.
- [x] Guruh shifrlash: har bir a'zo qurilmasiga alohida (pairwise) Double Ratchet fan-out. Hub guruh xabarini a'zolik bo'yicha tekshiradi, chiqarilgan a'zo yangi xabar olmaydi (alohida kalit yangilash kerak emas). MLS (RFC 9420) HALI YO'Q.
- [x] Multi-device: yangi qurilma logini `approved=0` bilan cheklangan (faqat /v1/me, /v1/logout, /v1/devices); mavjud qurilma `approve` qiladi; `revoke` sessiya, prekey va navbatni o'chiradi; oxirgi faol qurilmani bekor qilib bo'lmaydi.
- [x] Sinxronlash: yuborilgan xabarning "sync" nusxasi o'z boshqa qurilmalariga boradi; sync faqat o'z hisobidan qabul qilinadi, guruh ID payload va Hub metadata'si mos bo'lishi shart.
- [x] Testlar (haqiqiy Hub bilan): kontaktsiz xabar rad etiladi, bloklash, guruh (a'zo bo'lmagan/chiqarilgan, admin qoidalari, epoch), tasdiqlanmagan qurilma cheklovi, fan-out, sync, soxta sync rad etilishi, bekor qilish.
- [x] Tekshirildi (Go 1.22.2, Linux): gofmt, `go vet ./...`, `go test -race ./...` o'tdi. Fuzz, Windows build, `make check` yurgizilmagan.

Cheklovlar: yangi qurilma eski xabar tarixini olmaydi (tarix sinxronlash yo'q); guruh uchun MLS yo'q, katta guruhda fan-out qimmat; bloklash faqat shaxsiy chatga ta'sir qiladi (umumiy guruhda xabarlar davom etadi); qurilma tasdiqlash ikkinchi qurilmada safety-number/QR tekshiruvisiz (Hub orqali ishonchga tayanadi); kontaktlar/guruhlar mahalliy SQLite bilan sinxronlanmaydi va TUI ga ulanmagan; bir martalik kalitlarni to'ldirish yo'q; qalbaki init bir martalik kalitni sarflashi mumkin; bir vaqtdagi ikki tomonlama init hal qilinmagan.

## v0.5.0 — Phase 4 Messaging

- [x] `migrations/003_messaging.sql` (prekeys, offline_queue), `004_local_sessions.sql` (shifrlangan mahalliy sessiya va prekey'lar).
- [x] Hub: `PUT /v1/prekeys`, `GET /v1/users/{noor_id}/prekeys`, `POST /v1/messages`, `GET /v1/messages?after=N`, `POST /v1/messages/ack`. Hub faqat shifrlangan baytlarni saqlaydi; dublikat rad etiladi; payload 64 KiB, navbat 10000.
- [x] `internal/messaging` Engine: qurilmalarga fan-out, X3DH init sarlavhasi, ratchet holatini yuborishdan oldin saqlash.
- [x] `internal/store/sessions.go`: sessiya va prekey'lar master kalit bilan shifrlanib SQLite'da saqlanadi (qayta ochilganda tiklanadi).
- [x] Testlar: Hub orqali E2E (yuborish, olish, ack, dublikat, yomon prekey imzosi, autentifikatsiyasiz kirish), replay, buzilgan konvert, saqlashning shifrlanganligi.
- [x] Tekshirildi (Go 1.22.2, Linux): gofmt, `go vet ./...`, `go test -race ./...` o'tdi. Fuzz, Windows build va `make check` bu bosqichda yurgizilmagan.

Cheklovlar: bir vaqtdagi ikki tomonlama init hal qilinmagan; qalbaki init bir martalik kalitni sarflashi mumkin; Hub'da kontakt/bloklash tekshiruvi yo'q (Phase 5); yetkazildi/o'qildi holati va TUI ulanishi yo'q; bir martalik kalitlarni to'ldirish (replenish) yo'q.

## v0.4.0 — Phase 3 Security (protocol library)

- [x] `internal/protocol`: X3DH (signed + one-time prekeys) and Double Ratchet, XChaCha20-Poly1305, with session serialization.
- [x] Tests: both directions, out-of-order, skipped limit, replay, tamper, forged/swapped prekeys, one-time prekey reuse, serialization, fuzz (20 s, no panic).
- [x] `docs/CRYPTO.md` documents the design and its limits.
- Not done: Hub prekey endpoints, encrypted session storage, wiring into message flow (Phase 4); safety-number UI; MLS groups; independent audit. Do not use for sensitive communication yet.

## v0.3.0 — Phase 2 Identity

- [x] Hub assigns sequential NOOR IDs (`NOOR-000001`) at registration (migration 002).
- [x] Registration and login require a device proof: an Ed25519 signature over a domain-separated message by the device signing key. Login proofs carry a timestamp (±60 s) and cannot be replayed.
- [x] Each device has its own key pair and Hub record; sessions are bound to a device. Revoked devices and disabled users lose access immediately.
- [x] Endpoints: `/v1/register`, `/v1/login`, `/v1/me`, `/v1/logout`, `/v1/devices`. Per-IP rate limit (10/min) on register and login; equal-work login for unknown users.
- [x] Client package and CLI: `noor --server URL --username U --register|--login` (password read without echo). Plain http is refused except on localhost.
- [x] Verified: gofmt, vet, `go test ./...`, `go test -race ./...` pass; real server and client binaries registered and logged in end to end.

Not yet done: TUI login screens (Phase 11), approval of new devices by an existing device and device revocation API (Phase 6), session token persistence on the client, TLS certificate pinning, Windows binary.

The local vault ID (derived from the fingerprint) and the Hub NOOR ID are separate; the Hub ID is stored in the `server_noor_id` setting.

## v0.2.2 — Phase 1 Foundation hardening

- [x] Versioned, embedded SQL migrations (`migrations/*.sql` via `go:embed`), applied one per transaction with SHA-256 checksums in `schema_migrations`.
- [x] Refuses modified-after-applied migrations, version gaps, and databases newer than the binary.
- [x] Legacy v0.2.x databases (no history table) upgrade in place without data loss.
- [x] `Makefile` with `check` (gofmt, vet, test, race), `build`, `build-windows`.

Verified in the build sandbox (Go 1.27.4, Linux/amd64): `gofmt -l` clean, `go vet ./...` clean, `go test ./...` and `go test -race` pass, Linux `noor` and `noor-server` build.

Known gaps found in this phase:

- `go.sum` is not in the archive. Run `go mod tidy` with network access to generate it.
- Windows: `mattn/go-sqlite3` needs cgo, so a Windows `.exe` needs mingw-w64 (`BUILD_WINDOWS=1 ./scripts/build.sh`). A CGO-disabled build compiles but cannot open SQLite at runtime. No Windows binary was verified. Consider a pure-Go driver (modernc.org/sqlite).
- Server schema still lacks receipts, attachments, offline_queue, storage_nodes, audit_logs, groups; these belong to later phases.

## v0.2.0 — Local encrypted workspace

Implemented in source:

- [x] TUI navigation opens real screens for every menu entry.
- [x] SQLite schema for local profile, contacts, conversations, messages, files, devices, and settings.
- [x] Private local conversation journals.
- [x] Local group journals.
- [x] Contact add/list/delete and opening a local private journal.
- [x] XChaCha20-Poly1305 encryption at rest for message bodies and imported file contents.
- [x] File import/export with SHA-256 integrity checks; import limit 100 MiB.
- [x] Local Ed25519/X25519 identity creation and fingerprint display.
- [x] Local device record display and rename.
- [x] Local profile and server URL setting persistence.
- [x] Vault backup/restore primitives and CLI flags.
- [x] Store tests for contacts, conversations, message encryption, file encryption, settings, and backup/restore.

## Not implemented — do not imply otherwise

- [ ] Online registration/login flow from the TUI.
- [ ] Authenticated server API client and session lifecycle in the TUI.
- [ ] Server-side contacts/directory and contact verification.
- [ ] Remote private-message transport, delivery receipts, acknowledgements, and offline queue.
- [ ] Reviewed E2EE protocol with signed prekeys, one-time prekeys, ratchet, forward secrecy, and post-compromise security.
- [ ] Remote group membership and secure group key distribution.
- [ ] Actual multi-device enrollment, key synchronization, and remote device revocation.
- [ ] Network file transfer and hybrid storage replication.
- [ ] Password-wrapped/export-protected backup format.
- [ ] Rate limiting, abuse controls, recovery, operational deployment, and independent security audit.

## Verification constraints

At the time this revision was prepared, Go module downloads could not complete because this execution environment could not resolve `proxy.golang.org`. `gofmt` and shell syntax checks completed, and `go test ./internal/identity ./internal/logging` passed. A complete `go test ./...`, `go vet ./...`, and binary build could not be verified here. Run those commands in a network-enabled Go environment before relying on the build.

## v0.5.0 — Phase 4 Messaging (YOZILDI, HALI BUILD/TEST QILINMAGAN)

Bu bosqich kodi qo'lda ko'rib chiqildi; `go build`, `go vet`, `go test` shu bosqich uchun ishga tushirilmagan. Baseline (Phase 3) holati esa yashil edi.

- `migrations/003_messaging.sql`: `signed_prekeys`, `one_time_prekeys`, `offline_queue`.
- Hub: `PUT /v1/prekeys`, `GET /v1/users/{noor_id}/prekeys`, `POST /v1/messages`, `GET /v1/messages?after=N`, `POST /v1/messages/ack`. Hub faqat shifrlangan baytlarni saqlaydi; dublikat (qurilma, client_msg_id) bir marta saqlanadi; payload 64 KiB, navbat 10000 ta bilan cheklangan.
- Client: `internal/client/messages.go`. Engine: `internal/messaging` (qurilmalarga fan-out, X3DH init sarlavhasi, ratchet holatini yuborishdan oldin saqlash).
- Testlar yozildi (`internal/messaging/messaging_test.go`: aylanma, replay, buzilgan konvert), serverning o'zi uchun HTTP testlari YOZILMAGAN.

Ma'lum cheklovlar: `LocalPreKeys` va sessiyalar diskda saqlanmaydi (faqat `MemStore`); bir vaqtdagi ikki tomonlama init hal qilinmagan; qalbaki init bir martalik kalitni sarflashi mumkin; Hub'da kontakt/bloklash tekshiruvi yo'q (Phase 5); yetkazildi/o'qildi holati yo'q; TUI ga ulanmagan.
