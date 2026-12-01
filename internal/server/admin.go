// Phase 12: SHOOR administrator API.
// Super-admins can manage users/devices, view audit logs and system status.
// SHOOR cannot decrypt E2EE message contents — only metadata and account state.
package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (s *Server) requireAdmin(p principal) bool {
	return p.Role == "super_admin"
}

func (s *Server) adminOnly(next func(http.ResponseWriter, *http.Request, principal)) http.HandlerFunc {
	return s.authed(func(w http.ResponseWriter, r *http.Request, p principal) {
		if !s.requireAdmin(p) {
			writeErr(w, 403, "SHOOR admin required")
			return
		}
		next(w, r, p)
	})
}

func (s *Server) audit(ctx context.Context, p principal, action, target, detail string) {
	s.auditFull(ctx, p.UserID, p.NoorID, action, target, detail, "", "")
}

func (s *Server) auditFull(ctx context.Context, userID int64, noorID, action, target, detail, ip, ua string) {
	_, _ = s.DB.ExecContext(ctx,
		`INSERT INTO audit_logs(actor_user_id, actor_noor_id, action, target, detail, created_at, ip, user_agent) VALUES(?,?,?,?,?,?,?,?)`,
		userID, noorID, action, target, detail, nowUTC(), ip, ua)
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.Split(xff, ",")[0]
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if host != "" {
		return host
	}
	return r.RemoteAddr
}

// GET /v1/admin/users
func (s *Server) adminListUsers(w http.ResponseWriter, r *http.Request, p principal) {
	rows, err := s.DB.QueryContext(r.Context(),
		`SELECT id, COALESCE(noor_id,''), username, display_name, role, disabled, created_at FROM users ORDER BY id LIMIT 500`)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	type row struct {
		ID          int64  `json:"id"`
		NoorID      string `json:"noor_id"`
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
		Disabled    bool   `json:"disabled"`
		CreatedAt   string `json:"created_at"`
	}
	var list []row
	for rows.Next() {
		var u row
		var dis int
		if err := rows.Scan(&u.ID, &u.NoorID, &u.Username, &u.DisplayName, &u.Role, &dis, &u.CreatedAt); err != nil {
			writeErr(w, 500, "internal error")
			return
		}
		u.Disabled = dis != 0
		list = append(list, u)
	}
	s.audit(r.Context(), p, "list_users", "", fmt.Sprintf("count=%d", len(list)))
	writeJSON(w, 200, map[string]any{"ok": true, "users": list})
}

// POST /v1/admin/users/{noor_id}/disable  body: {"disabled": true|false}
func (s *Server) adminSetDisabled(w http.ResponseWriter, r *http.Request, p principal) {
	noorID := r.PathValue("noor_id")
	var body struct {
		Disabled bool `json:"disabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	uid, _, err := s.userID(r.Context(), noorID)
	if err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	if uid == p.UserID {
		writeErr(w, 400, "cannot disable yourself")
		return
	}
	dis := 0
	if body.Disabled {
		dis = 1
	}
	res, err := s.DB.ExecContext(r.Context(), `UPDATE users SET disabled=? WHERE id=?`, dis, uid)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		writeErr(w, 404, "user not found")
		return
	}
	if body.Disabled {
		// Kill sessions for disabled user.
		_, _ = s.DB.ExecContext(r.Context(), `DELETE FROM sessions WHERE user_id=?`, uid)
	}
	s.audit(r.Context(), p, "set_disabled", noorID, fmt.Sprintf("disabled=%v", body.Disabled))
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /v1/admin/devices?noor_id=
func (s *Server) adminListDevices(w http.ResponseWriter, r *http.Request, p principal) {
	noorID := strings.TrimSpace(r.URL.Query().Get("noor_id"))
	var rows *sql.Rows
	var err error
	if noorID != "" {
		rows, err = s.DB.QueryContext(r.Context(),
			`SELECT d.id, u.noor_id, d.device_name, d.revoked, COALESCE(d.approved,1), COALESCE(d.last_seen_at,''), d.created_at
			 FROM devices d JOIN users u ON u.id=d.user_id WHERE u.noor_id=? ORDER BY d.id LIMIT 500`, noorID)
	} else {
		rows, err = s.DB.QueryContext(r.Context(),
			`SELECT d.id, u.noor_id, d.device_name, d.revoked, COALESCE(d.approved,1), COALESCE(d.last_seen_at,''), d.created_at
			 FROM devices d JOIN users u ON u.id=d.user_id ORDER BY d.id DESC LIMIT 500`)
	}
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	type drow struct {
		ID        int64  `json:"id"`
		NoorID    string `json:"noor_id"`
		Name      string `json:"name"`
		Revoked   bool   `json:"revoked"`
		Approved  bool   `json:"approved"`
		LastSeen  string `json:"last_seen_at"`
		CreatedAt string `json:"created_at"`
	}
	var list []drow
	for rows.Next() {
		var d drow
		var rev, appr int
		if err := rows.Scan(&d.ID, &d.NoorID, &d.Name, &rev, &appr, &d.LastSeen, &d.CreatedAt); err != nil {
			writeErr(w, 500, "internal error")
			return
		}
		d.Revoked, d.Approved = rev != 0, appr != 0
		list = append(list, d)
	}
	s.audit(r.Context(), p, "list_devices", noorID, fmt.Sprintf("count=%d", len(list)))
	writeJSON(w, 200, map[string]any{"ok": true, "devices": list})
}

// POST /v1/admin/devices/{id}/revoke
func (s *Server) adminRevokeDevice(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeErr(w, 400, "invalid device id")
		return
	}
	var owner int64
	err = s.DB.QueryRowContext(r.Context(), `SELECT user_id FROM devices WHERE id=?`, id).Scan(&owner)
	if err != nil {
		writeErr(w, 404, "device not found")
		return
	}
	_, err = s.DB.ExecContext(r.Context(), `UPDATE devices SET revoked=1 WHERE id=?`, id)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	_, _ = s.DB.ExecContext(r.Context(), `DELETE FROM sessions WHERE device_id=?`, id)
	_, _ = s.DB.ExecContext(r.Context(), `DELETE FROM offline_queue WHERE recipient_device_id=?`, id)
	s.audit(r.Context(), p, "revoke_device", fmt.Sprintf("%d", id), fmt.Sprintf("owner_user_id=%d", owner))
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /v1/admin/audit?limit=100
func (s *Server) adminAuditLog(w http.ResponseWriter, r *http.Request, p principal) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	rows, err := s.DB.QueryContext(r.Context(),
		`SELECT id, COALESCE(actor_user_id,0), actor_noor_id, action, target, detail, created_at,
		 COALESCE(ip,''), COALESCE(user_agent,'')
		 FROM audit_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	type entry struct {
		ID          int64  `json:"id"`
		ActorUserID int64  `json:"actor_user_id"`
		ActorNoorID string `json:"actor_noor_id"`
		Action      string `json:"action"`
		Target      string `json:"target"`
		Detail      string `json:"detail"`
		CreatedAt   string `json:"created_at"`
		IP          string `json:"ip"`
		UserAgent   string `json:"user_agent"`
	}
	var list []entry
	for rows.Next() {
		var e entry
		if err := rows.Scan(&e.ID, &e.ActorUserID, &e.ActorNoorID, &e.Action, &e.Target, &e.Detail, &e.CreatedAt, &e.IP, &e.UserAgent); err != nil {
			writeErr(w, 500, "internal error")
			return
		}
		list = append(list, e)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "entries": list})
}

// GET /v1/admin/status
func (s *Server) adminStatus(w http.ResponseWriter, r *http.Request, p principal) {
	var users, devices, sessions, queue, groups int
	_ = s.DB.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM users`).Scan(&users)
	_ = s.DB.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM devices WHERE revoked=0`).Scan(&devices)
	_ = s.DB.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM sessions`).Scan(&sessions)
	_ = s.DB.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM offline_queue`).Scan(&queue)
	_ = s.DB.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM hub_groups`).Scan(&groups)
	s.audit(r.Context(), p, "status", "", "")
	writeJSON(w, 200, map[string]any{
		"ok": true,
		"status": map[string]any{
			"users":          users,
			"active_devices": devices,
			"sessions":       sessions,
			"offline_queue":  queue,
			"groups":         groups,
			"server_time":    time.Now().UTC().Format(time.RFC3339),
			"storage_tokens": len(s.StorageTokenKey) == 64,
		},
	})
}
