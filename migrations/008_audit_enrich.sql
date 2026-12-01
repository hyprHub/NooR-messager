-- Phase 15: enrich audit_logs with network context and auth events support.
ALTER TABLE audit_logs ADD COLUMN ip TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN user_agent TEXT NOT NULL DEFAULT '';
