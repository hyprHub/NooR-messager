# NOOR E2EE protocol (Phase 3)

Package `internal/protocol`. Private chats only; groups are Phase 5.

## Construction
- **Key agreement:** X3DH per Signal's published specification. Identity DH key is the device X25519 key; the Ed25519 device key signs the signed prekey together with the identity DH key and prekey id. One-time prekeys are optional and are deleted on first use.
- **Messaging:** Double Ratchet per Signal's specification. Root KDF: HKDF-SHA256 (salt = root key). Chain KDF: HMAC-SHA256 (0x01 message key, 0x02 chain key). Each message key is expanded with HKDF into an XChaCha20-Poly1305 key and nonce (one use per key).
- **Associated data:** `IK_sender || IK_receiver || header(DH, PN, N)`, so identities and headers are authenticated.
- **Safety limits:** at most 1000 skipped keys per chain and 2000 stored; session state changes only after successful decryption; replays fail because consumed keys are deleted.

## Properties
Forward secrecy (per-message keys deleted), post-compromise security (DH ratchet), replay and tamper rejection, deniable-style authentication via DH (no per-message signatures).

## Limitations (read before relying on this)
- Written from the published specs with standard primitives. It is **not** libsignal, has **no independent audit**, and no formal verification. Treat it as unreviewed.
- The library trusts `IdentitySign` only as far as the caller does: apps must compare fingerprints (safety numbers) out of band. The UI for this is not built yet.
- Not yet wired to the Hub: prekey upload/fetch endpoints, session persistence (encrypted with the vault key) and message transport arrive in Phase 4.
- X3DH does not hide metadata from the Hub; header ratchet keys are visible to it.
- Group chats will need MLS (RFC 9420) or equivalent; none exists here yet.
