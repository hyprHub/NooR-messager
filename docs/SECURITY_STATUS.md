# NOOR Security Status — v0.2.0

## Implemented for the local installation

- Passwords in the separate server foundation are hashed with Argon2id and random salts.
- Local message bodies and imported file contents are encrypted before storage using XChaCha20-Poly1305.
- A random 256-bit local master key is stored separately in `master.key`.
- The local Ed25519 signing identity and X25519 exchange identity are persisted in `identity.json`.
- On Linux, the NOOR data directory is `0700`; the SQLite database, `master.key`, and `identity.json` are `0600`.
- Exported file contents are checked against stored SHA-256 and size metadata before writing.
- Backups use SQLite `VACUUM INTO` for a consistent database snapshot and restore refuses to overwrite a non-empty target directory.

## Important limitations

- This is local at-rest encryption, not user-to-user End-to-End Encryption.
- The local master key is not password-wrapped. A backup archive includes this key and must be protected as sensitive data.
- SQLite metadata such as contacts, conversation titles, file names, sizes, and timestamps is not field-encrypted.
- The TUI does not connect to the server foundation. Messages and groups are local journals only.
- Network E2EE, signed prekeys, one-time prekeys, a ratchet, forward secrecy, post-compromise security, and group key distribution are not implemented.
- X25519/Ed25519 key material is present locally but is not yet used in a reviewed peer-to-peer protocol.
- Device UI manages the local installation record only; remote device enrollment/revocation is not implemented.
- The server foundation lacks message endpoints, authenticated API middleware, rate limiting, abuse controls, and operational hardening.
- No independent security audit has been performed.

## Operational warning

Do not expose the development server to the public internet. Do not use this build to exchange sensitive information with another person. Before any production release, implement and independently review a standard E2EE protocol, complete authenticated transport and device lifecycle, and conduct security testing.
