# NOOR Threat Model (summary)

## Assets

- User message plaintext and file keys
- Long-term identity private keys
- Hub account access (password, sessions)
- Audit integrity

## Adversaries

1. **Network attacker** — mitigated by TLS 1.3 (required off-loopback) and E2EE.
2. **Malicious Hub operator** — can drop/reorder metadata, block users; cannot read E2EE bodies or file keys if clients honest.
3. **Malicious Storage** — sees ciphertext sizes/hashes; cannot decrypt without file key.
4. **Device thief** — vault protected by OS permissions; password-protected backup recommended.
5. **Compromised SHOOR admin** — can disable users/revoke devices/deploy updates; cannot decrypt messages.

## Non-goals (current)

- MLS group efficiency / transcript consistency under active partitions
- Formal verification of ratchet implementation
- Anonymous registration / metadata protection against Hub
- Append-only audit log resistant to Hub DB rewrite

## Residual risks

- Group chat = pairwise fan-out (cost + no MLS)
- Audit log editable by anyone with Hub DB access
- TUI live send/receive still relies on CLI login session + engine (partial UX)
- Windows client uses same codebase; deploy with proper CGO/toolchain in CI for sqlite if required
