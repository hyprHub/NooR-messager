// Phase 12: signed update registry endpoints for SHOOR.
package server

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"

	"noor/internal/updater"
)

// UpdateKey is optional; when set, deploy accepts and stores signed manifests.
// Clients fetch active updates via GET /v1/updates/{platform}.

// GET /v1/updates/{platform} — public to authenticated users
func (s *Server) listUpdates(w http.ResponseWriter, r *http.Request, p principal) {
	platform := r.PathValue("platform")
	if platform == "" {
		writeErr(w, 400, "platform required")
		return
	}
	rows, err := s.DB.QueryContext(r.Context(),
		`SELECT version, platform, sha256, signature, url, notes, active, created_at
		 FROM app_updates WHERE platform=? ORDER BY id DESC LIMIT 20`, platform)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	type item struct {
		Version   string `json:"version"`
		Platform  string `json:"platform"`
		SHA256    string `json:"sha256"`
		Signature string `json:"signature"`
		URL       string `json:"url"`
		Notes     string `json:"notes"`
		Active    bool   `json:"active"`
		CreatedAt string `json:"created_at"`
	}
	var list []item
	for rows.Next() {
		var it item
		var active int
		var sig []byte
		if err := rows.Scan(&it.Version, &it.Platform, &it.SHA256, &sig, &it.URL, &it.Notes, &active, &it.CreatedAt); err != nil {
			writeErr(w, 500, "internal error")
			return
		}
		it.Signature = hex.EncodeToString(sig)
		it.Active = active != 0
		list = append(list, it)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "updates": list})
}

// POST /v1/admin/updates/deploy — body is updater.Manifest JSON (already signed)
func (s *Server) adminDeployUpdate(w http.ResponseWriter, r *http.Request, p principal) {
	if len(s.UpdateKey) != ed25519.PublicKeySize {
		// If no dedicated update key, reuse storage token public key for tests/dev.
		if len(s.StorageTokenKey) == ed25519.PrivateKeySize {
			s.UpdateKey = s.StorageTokenKey.Public().(ed25519.PublicKey)
		} else {
			writeErr(w, 503, "update signing key not configured")
			return
		}
	}
	var m updater.Manifest
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		writeErr(w, 400, "invalid manifest")
		return
	}
	if err := updater.VerifyManifest(s.UpdateKey, m); err != nil {
		writeErr(w, 400, "manifest signature invalid: "+err.Error())
		return
	}
	sig, _ := hex.DecodeString(m.Signature)
	// Deactivate previous active for platform, insert new as active.
	tx, err := s.DB.BeginTx(r.Context(), nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(r.Context(), `UPDATE app_updates SET active=0 WHERE platform=?`, m.Platform); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	_, err = tx.ExecContext(r.Context(),
		`INSERT INTO app_updates(version, platform, sha256, signature, url, notes, active, created_at)
		 VALUES(?,?,?,?,?,?,1,?)
		 ON CONFLICT(version, platform) DO UPDATE SET platform=excluded.platform, sha256=excluded.sha256,
		 signature=excluded.signature, url=excluded.url, notes=excluded.notes, active=1`,
		m.Version, m.Platform, strings.ToLower(m.SHA256), sig, m.URL, m.Notes, nowUTC())
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	if err = tx.Commit(); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.audit(r.Context(), p, "update_deploy", m.Version, m.Platform)
	writeJSON(w, 200, map[string]any{"ok": true, "version": m.Version, "platform": m.Platform})
}

// POST /v1/admin/updates/rollback  body: {"platform":"...","version":"..."}
func (s *Server) adminRollbackUpdate(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Platform string `json:"platform"`
		Version  string `json:"version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Platform == "" || body.Version == "" {
		writeErr(w, 400, "platform and version required")
		return
	}
	tx, err := s.DB.BeginTx(r.Context(), nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRowContext(r.Context(),
		`SELECT id FROM app_updates WHERE platform=? AND version=?`, body.Platform, body.Version).Scan(&id)
	if err != nil {
		writeErr(w, 404, "update not found")
		return
	}
	if _, err = tx.ExecContext(r.Context(), `UPDATE app_updates SET active=0 WHERE platform=?`, body.Platform); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	if _, err = tx.ExecContext(r.Context(), `UPDATE app_updates SET active=1 WHERE id=?`, id); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	if err = tx.Commit(); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.audit(r.Context(), p, "update_rollback", body.Version, body.Platform)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /v1/admin/updates/history
func (s *Server) adminUpdateHistory(w http.ResponseWriter, r *http.Request, p principal) {
	rows, err := s.DB.QueryContext(r.Context(),
		`SELECT version, platform, sha256, active, created_at FROM app_updates ORDER BY id DESC LIMIT 50`)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var ver, plat, sum, created string
		var active int
		if err := rows.Scan(&ver, &plat, &sum, &active, &created); err != nil {
			writeErr(w, 500, "internal error")
			return
		}
		list = append(list, map[string]any{
			"version": ver, "platform": plat, "sha256": sum,
			"active": active != 0, "created_at": created,
		})
	}
	writeJSON(w, 200, map[string]any{"ok": true, "history": list})
}
