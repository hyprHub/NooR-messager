# NOOR file transfer (Phase 7)

Encrypted, chunked, resumable file transfer between a sender, a Storage node and a recipient.
Code: `internal/transfer` (client side), `internal/storage` + `cmd/noor-storage` (node).

## Flow

1. **Prepare** (sender, local): random 256-bit file key, random 16-byte file ID and nonce prefix; one pass over the file
   computes SHA-256 of the plaintext and of every ciphertext chunk -> `Manifest`.
2. **Deliver the key**: `Attachment{Manifest, Key}` goes to the recipient inside an E2EE message (Phase 4 engine).
   The Storage node never receives the key.
3. **Upload**: `POST /v1/blobs/{id}` declares chunk hashes and sizes (idempotent; returns chunks already stored),
   `PUT .../chunks/{n}` for each missing chunk (parallel, retried), `POST .../complete`.
4. **Download** (recipient): fetch chunks, verify each against the manifest hash, decrypt, write into `<dst>.noor-part`,
   verify the whole-file SHA-256, then rename to `<dst>`.

## Cryptography

- Per chunk: AEAD (production: XChaCha20-Poly1305, `transfer/xchacha`). Nonce = `nonce_prefix || uint64 index`.
  The key is unique per file, and each (key, index) seals exactly one plaintext, so nonces never repeat under a key.
- AAD = `"NOOR-FILE-v1" || file_id || chunk_size || file_size || index`. Reordering, truncation, extension or a forged
  manifest geometry fails authentication.
- Three integrity layers: storage checks each chunk against the declared hash on upload; the recipient re-checks each
  chunk against the manifest; the AEAD tag authenticates it; the whole plaintext hash is checked before the file appears.

## Storage node security

- Accepts only Ed25519-signed capability tokens (`internal/storage/token.go`): bound to one file ID, one scope
  (`put` or `get`), a subject (NOOR ID) and an expiry. The node holds only the Hub **public** key.
- The first `put` token's subject owns the blob; other subjects cannot init, upload to or delete it.
- Downloads are refused until the owner completes the blob. Uploads are refused after completion.
- Limits: 4 GiB per file, 64 KiB-8 MiB chunks, <= 65 537 chunks, optional total quota, bounded concurrent chunk
  requests (503 + retry), request body limits, strict ID validation (32 lowercase hex, no path traversal).
- `noor-storage` refuses to listen on a non-loopback address without TLS and enforces TLS 1.3 minimum.
- The client refuses plain HTTP except to loopback, never follows redirects (token leak/downgrade), and sanitizes
  sender-chosen file names (`SanitizeName`: no directories, control chars, Windows-illegal chars or reserved names).

## Resume

- Upload: re-running `Upload` asks the node which chunks it has and sends only the rest.
- Download: progress is saved in `<dst>.noor-state` (atomic write, after fsync of the part file). Cancelled, failed or
  crashed downloads continue with the missing chunks. A whole-file mismatch deletes the partial file and state.

## Limits and what is NOT done yet

- **Hub token issuing is not implemented** (Phase 8). Today tokens can only be minted by code holding the Hub private
  key (tests do this). The Hub must check contact/group permission before issuing `get` tokens.
- Not wired into the TUI, the message envelope, the local `attachments` table, or `cmd/noor` (Phases 7 follow-up / 11).
- Single node only; no replication, no garbage collection of abandoned uploads, no per-subject rate limits (Phase 8).
- Whole file is hashed twice on send (Prepare, then re-seal during Upload); files are not stored encrypted at rest on the
  sender. Ciphertext sizes (and thus approximate file size) are visible to the node.
- Download state is trusted; corruption of the `.noor-part` file is caught by the final SHA-256, not per chunk on resume.
- A recipient with a valid `get` token and the manifest can download repeatedly until the token expires.
- Not audited. Do not use for sensitive data.
