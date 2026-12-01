# Phase 14 — TUI ↔ Hub bridge

- `internal/store` HubSession save/load/clear (token + device)
- `internal/hubbridge` Connect / Login / Ping / SyncContacts / FetchInbox
- CLI `-login`/`-register` persists full session
- TUI Dashboard shows Hub URL + session status
- `client.Me` includes `role`

# Phase 15 — Hardening

- Migration `008_audit_enrich.sql`: `ip`, `user_agent` on audit_logs
- Auth success audit: `register`, `login` with IP/UA
- Admin audit API returns IP/UA
- Architecture, threat model, user/admin guides
