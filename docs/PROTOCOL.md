# NOOR P2P Wire Protocol (`/noor/p2p/1.0.0`)

## 1. Transport & Framing

All P2P streams run over `go-libp2p` authenticated transport (Noise or TLS 1.3) on stream protocol ID `/noor/p2p/1.0.0`.

Each frame uses a strict length-prefixed binary header:

```
+-------------------+-------------+------------+----------------------+
| Length (4B BE)    | Version (1B)| Type (1B)  | Payload (Length - 2) |
+-------------------+-------------+------------+----------------------+
```

- **MaxFrameSize:** `1,048,576` bytes (1 MiB hard cap). Frames smaller than 2 bytes or larger than `MaxFrameSize` are rejected before allocation.
- **ProtocolVersion:** `1`. Unknown versions are rejected safely and penalize peer reputation.

## 2. Frame Types

| Type ID | Name | Direction | Purpose |
|---|---|---|---|
| `1` | `FrameEnvelope` | Peer -> Peer | Direct delivery of signed E2EE `Envelope` |
| `2` | `FrameAck` | Peer -> Peer | Signed `DeliveryAck` (`delivered` / `read`) or relay ack |
| `3` | `FrameRelayStore` | Sender -> Relay | Store ciphertext `Envelope` for offline recipient |
| `4` | `FrameRelayFetch` | Recipient -> Relay | Request pending envelopes for `recipient_routing_id` |
| `5` | `FrameRelayBatch` | Relay -> Recipient | JSON array of stored `Envelope` payloads |
| `6` | `FrameSyncRequest` | Device -> Device | Request missing events since `(lamport_ts, device_seq)` |
| `7` | `FrameSyncResponse` | Device -> Device | Batch of signed events |
| `8` | `FramePreKeyRequest` | Peer -> Peer | Request X3DH `PreKeyBundle` |
| `9` | `FramePreKeyResponse` | Peer -> Peer | Return X3DH `PreKeyBundle` |
| `10` | `FramePing` | Any | Application health check / relay store confirmation |
| `11` | `FramePong` | Any | Health check / store acknowledgement |

## 3. Security & Abuse Controls

- **Envelope Verification:** Every `Envelope` carries an Ed25519 signature over `(MessageID, SenderID, SenderDeviceID, RecipientRoutingID, SenderSigningPub, EphemeralPub, Nonce, Ciphertext, CreatedAt, ExpiresAt, ProtocolVersion)` plus an optional `DeviceCertificate` signed by the user's root key.
- **Relay Isolation:** Relays verify signature, expiration (`ExpiresAt > now`), `HopCount <= MaxHopCount`, `MaxMessageBytes`, per-peer rate limits, and global/per-peer storage quotas without decrypting `Ciphertext`.
- **Replay & Deduplication:** Recipients record `MessageID` in the `inbox` table atomically before decrypting/applying events.
- **Compatibility:** Future protocol versions will negotiate `/noor/p2p/2.0.0` via libp2p multistream-select while preserving `Version = 1` parsing.
