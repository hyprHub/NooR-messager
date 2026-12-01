package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
)

type queryer interface {
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

func (s *Server) userID(ctx context.Context, noorID string) (int64, string, error) {
	var id int64
	var name string
	err := s.DB.QueryRowContext(ctx, "SELECT id,display_name FROM users WHERE noor_id=? AND disabled=0", noorID).Scan(&id, &name)
	return id, name, err
}

func contactStatus(ctx context.Context, q queryer, a, b int64) string {
	var st string
	_ = q.QueryRowContext(ctx, "SELECT status FROM hub_contacts WHERE user_id=? AND peer_user_id=?", a, b).Scan(&st)
	return st
}

func (s *Server) accepted(ctx context.Context, a, b int64) bool {
	return contactStatus(ctx, s.DB, a, b) == "accepted" && contactStatus(ctx, s.DB, b, a) == "accepted"
}

func (s *Server) sharedGroup(ctx context.Context, a, b int64) bool {
	var one int
	return s.DB.QueryRowContext(ctx, `SELECT 1 FROM hub_group_members x JOIN hub_group_members y ON x.group_pk=y.group_pk
 WHERE x.user_id=? AND y.user_id=? LIMIT 1`, a, b).Scan(&one) == nil
}

func (s *Server) inGroup(ctx context.Context, gid string, uid int64) bool {
	var one int
	return s.DB.QueryRowContext(ctx, `SELECT 1 FROM hub_group_members m JOIN hub_groups g ON g.id=m.group_pk WHERE g.group_id=? AND m.user_id=?`, gid, uid).Scan(&one) == nil
}

// canReach prekey olish uchun: o'zi, qabul qilingan kontakt yoki umumiy guruh.
func (s *Server) canReach(ctx context.Context, a, b int64) bool {
	return a == b || s.accepted(ctx, a, b) || s.sharedGroup(ctx, a, b)
}

type noorIn struct {
	NoorID string `json:"noor_id"`
	Accept bool   `json:"accept"`
}

func (s *Server) lookupUser(w http.ResponseWriter, r *http.Request, p principal) {
	noor := r.PathValue("noor_id")
	_, name, err := s.userID(r.Context(), noor)
	if err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "noor_id": noor, "display_name": name})
}

func setStatus(ctx context.Context, tx *sql.Tx, a, b int64, st string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO hub_contacts(user_id,peer_user_id,status,created_at) VALUES(?,?,?,?)
 ON CONFLICT(user_id,peer_user_id) DO UPDATE SET status=excluded.status`, a, b, st, nowUTC())
	return err
}

func (s *Server) contactRequest(w http.ResponseWriter, r *http.Request, p principal) {
	var in noorIn
	if !decode(w, r, &in) {
		return
	}
	tid, _, err := s.userID(r.Context(), in.NoorID)
	if err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	if tid == p.UserID {
		writeErr(w, 400, "cannot add yourself")
		return
	}
	tx, err := s.DB.BeginTx(r.Context(), nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	ctx := r.Context()
	mine, theirs := contactStatus(ctx, tx, p.UserID, tid), contactStatus(ctx, tx, tid, p.UserID)
	status := "pending"
	switch {
	case mine == "accepted":
		status = "accepted"
	case mine == "blocked":
		writeErr(w, 409, "contact is blocked; unblock first")
		return
	case theirs == "blocked":
		// Bloklangan tomon haqida ma'lumot bermaymiz: jimgina "pending".
	case theirs == "pending_out":
		if err = setStatus(ctx, tx, p.UserID, tid, "accepted"); err == nil {
			err = setStatus(ctx, tx, tid, p.UserID, "accepted")
		}
		status = "accepted"
	case mine == "pending_out":
	default:
		if err = setStatus(ctx, tx, p.UserID, tid, "pending_out"); err == nil {
			err = setStatus(ctx, tx, tid, p.UserID, "pending_in")
		}
	}
	if err != nil || tx.Commit() != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "status": status})
}

func (s *Server) contactRespond(w http.ResponseWriter, r *http.Request, p principal) {
	var in noorIn
	if !decode(w, r, &in) {
		return
	}
	tid, _, err := s.userID(r.Context(), in.NoorID)
	if err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	ctx := r.Context()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	if contactStatus(ctx, tx, p.UserID, tid) != "pending_in" {
		writeErr(w, 409, "no pending request from this user")
		return
	}
	if in.Accept {
		if err = setStatus(ctx, tx, p.UserID, tid, "accepted"); err == nil {
			err = setStatus(ctx, tx, tid, p.UserID, "accepted")
		}
	} else {
		_, err = tx.ExecContext(ctx, "DELETE FROM hub_contacts WHERE (user_id=? AND peer_user_id=?) OR (user_id=? AND peer_user_id=?)", p.UserID, tid, tid, p.UserID)
	}
	if err != nil || tx.Commit() != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) contactBlock(w http.ResponseWriter, r *http.Request, p principal) {
	var in noorIn
	if !decode(w, r, &in) {
		return
	}
	tid, _, err := s.userID(r.Context(), in.NoorID)
	if err != nil || tid == p.UserID {
		writeErr(w, 404, "user not found")
		return
	}
	ctx := r.Context()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	err = setStatus(ctx, tx, p.UserID, tid, "blocked")
	if err == nil && contactStatus(ctx, tx, tid, p.UserID) != "blocked" {
		_, err = tx.ExecContext(ctx, "DELETE FROM hub_contacts WHERE user_id=? AND peer_user_id=?", tid, p.UserID)
	}
	if err != nil || tx.Commit() != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// contactDelete kontaktni olib tashlaydi yoki blokni yechadi.
func (s *Server) contactDelete(w http.ResponseWriter, r *http.Request, p principal) {
	tid, _, err := s.userID(r.Context(), r.PathValue("noor_id"))
	if err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	ctx := r.Context()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, "DELETE FROM hub_contacts WHERE user_id=? AND peer_user_id=?", p.UserID, tid)
	if err == nil && contactStatus(ctx, tx, tid, p.UserID) != "blocked" {
		_, err = tx.ExecContext(ctx, "DELETE FROM hub_contacts WHERE user_id=? AND peer_user_id=?", tid, p.UserID)
	}
	if err != nil || tx.Commit() != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) contactList(w http.ResponseWriter, r *http.Request, p principal) {
	rows, err := s.DB.QueryContext(r.Context(), `SELECT u.noor_id,u.display_name,c.status FROM hub_contacts c JOIN users u ON u.id=c.peer_user_id
 WHERE c.user_id=? ORDER BY u.noor_id`, p.UserID)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	type row struct {
		NoorID      string `json:"noor_id"`
		DisplayName string `json:"display_name"`
		Status      string `json:"status"`
	}
	out := []row{}
	for rows.Next() {
		var x row
		if rows.Scan(&x.NoorID, &x.DisplayName, &x.Status) != nil {
			writeErr(w, 500, "internal error")
			return
		}
		out = append(out, x)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "contacts": out})
}

// ---- Guruhlar ----
// Guruh xabarlari har bir a'zo qurilmasiga alohida (pairwise) shifrlanadi;
// Hub faqat a'zolikni biladi. A'zolik o'zgarganda epoch oshadi.

func (s *Server) groupRow(ctx context.Context, gid string) (pk int64, epoch int, err error) {
	err = s.DB.QueryRowContext(ctx, "SELECT id,epoch FROM hub_groups WHERE group_id=?", gid).Scan(&pk, &epoch)
	return
}

func (s *Server) memberRole(ctx context.Context, q queryer, pk, uid int64) string {
	var role string
	_ = q.QueryRowContext(ctx, "SELECT role FROM hub_group_members WHERE group_pk=? AND user_id=?", pk, uid).Scan(&role)
	return role
}

type createGroupReq struct {
	Name    string   `json:"name"`
	Members []string `json:"members"`
}

func (s *Server) createGroup(w http.ResponseWriter, r *http.Request, p principal) {
	var in createGroupReq
	if !decode(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 80 || len(in.Members) > 255 {
		writeErr(w, 400, "invalid group name or member list")
		return
	}
	ctx := r.Context()
	ids := map[int64]bool{}
	for _, n := range in.Members {
		tid, _, err := s.userID(ctx, n)
		if err != nil {
			writeErr(w, 404, "member not found: "+n)
			return
		}
		if tid == p.UserID {
			continue
		}
		if !s.accepted(ctx, p.UserID, tid) {
			writeErr(w, 403, "member is not an accepted contact: "+n)
			return
		}
		ids[tid] = true
	}
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	gid := "GRP-" + hex.EncodeToString(b)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "INSERT INTO hub_groups(group_id,name,created_by,created_at) VALUES(?,?,?,?)", gid, in.Name, p.UserID, nowUTC())
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	pk, _ := res.LastInsertId()
	_, err = tx.ExecContext(ctx, "INSERT INTO hub_group_members(group_pk,user_id,role,added_at) VALUES(?,?,'admin',?)", pk, p.UserID, nowUTC())
	for id := range ids {
		if err != nil {
			break
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO hub_group_members(group_pk,user_id,role,added_at) VALUES(?,?,'member',?)", pk, id, nowUTC())
	}
	if err != nil || tx.Commit() != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "group_id": gid})
}

func (s *Server) listGroups(w http.ResponseWriter, r *http.Request, p principal) {
	rows, err := s.DB.QueryContext(r.Context(), `SELECT g.group_id,g.name,g.epoch,m.role FROM hub_group_members m JOIN hub_groups g ON g.id=m.group_pk
 WHERE m.user_id=? ORDER BY g.id`, p.UserID)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	type row struct {
		GroupID string `json:"group_id"`
		Name    string `json:"name"`
		Epoch   int    `json:"epoch"`
		Role    string `json:"role"`
	}
	out := []row{}
	for rows.Next() {
		var x row
		if rows.Scan(&x.GroupID, &x.Name, &x.Epoch, &x.Role) != nil {
			writeErr(w, 500, "internal error")
			return
		}
		out = append(out, x)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "groups": out})
}

func (s *Server) getGroup(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	gid := r.PathValue("gid")
	pk, epoch, err := s.groupRow(ctx, gid)
	if err != nil || s.memberRole(ctx, s.DB, pk, p.UserID) == "" {
		writeErr(w, 404, "group not found")
		return
	}
	var name string
	_ = s.DB.QueryRowContext(ctx, "SELECT name FROM hub_groups WHERE id=?", pk).Scan(&name)
	rows, err := s.DB.QueryContext(ctx, `SELECT u.noor_id,u.display_name,m.role FROM hub_group_members m JOIN users u ON u.id=m.user_id WHERE m.group_pk=? ORDER BY u.id`, pk)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	type mem struct {
		NoorID      string `json:"noor_id"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
	}
	ms := []mem{}
	for rows.Next() {
		var x mem
		if rows.Scan(&x.NoorID, &x.DisplayName, &x.Role) != nil {
			writeErr(w, 500, "internal error")
			return
		}
		ms = append(ms, x)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "group_id": gid, "name": name, "epoch": epoch, "members": ms})
}

func (s *Server) bumpEpoch(ctx context.Context, tx *sql.Tx, pk int64) error {
	_, err := tx.ExecContext(ctx, "UPDATE hub_groups SET epoch=epoch+1 WHERE id=?", pk)
	return err
}

func (s *Server) addGroupMember(w http.ResponseWriter, r *http.Request, p principal) {
	var in noorIn
	if !decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	pk, _, err := s.groupRow(ctx, r.PathValue("gid"))
	if err != nil || s.memberRole(ctx, s.DB, pk, p.UserID) != "admin" {
		writeErr(w, 403, "only a group admin can add members")
		return
	}
	tid, _, err := s.userID(ctx, in.NoorID)
	if err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	if !s.accepted(ctx, p.UserID, tid) {
		writeErr(w, 403, "user is not an accepted contact")
		return
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO hub_group_members(group_pk,user_id,role,added_at) VALUES(?,?,'member',?)", pk, tid, nowUTC())
	if err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			err = s.bumpEpoch(ctx, tx, pk)
		}
	}
	if err != nil || tx.Commit() != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) removeGroupMember(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	pk, _, err := s.groupRow(ctx, r.PathValue("gid"))
	if err != nil {
		writeErr(w, 404, "group not found")
		return
	}
	tid, _, err := s.userID(ctx, r.PathValue("noor_id"))
	if err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	if tid != p.UserID && s.memberRole(ctx, s.DB, pk, p.UserID) != "admin" {
		writeErr(w, 403, "only a group admin can remove other members")
		return
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	role := s.memberRole(ctx, tx, pk, tid)
	if role == "" {
		writeErr(w, 404, "not a group member")
		return
	}
	var members, admins int
	_ = tx.QueryRowContext(ctx, "SELECT COUNT(*),COALESCE(SUM(role='admin'),0) FROM hub_group_members WHERE group_pk=?", pk).Scan(&members, &admins)
	if role == "admin" && admins == 1 && members > 1 {
		writeErr(w, 409, "promote another admin first")
		return
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM hub_group_members WHERE group_pk=? AND user_id=?", pk, tid); err == nil {
		if members == 1 {
			_, err = tx.ExecContext(ctx, "DELETE FROM hub_groups WHERE id=?", pk)
		} else {
			err = s.bumpEpoch(ctx, tx, pk)
		}
	}
	if err != nil || tx.Commit() != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) promoteGroupAdmin(w http.ResponseWriter, r *http.Request, p principal) {
	var in noorIn
	if !decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	pk, _, err := s.groupRow(ctx, r.PathValue("gid"))
	if err != nil || s.memberRole(ctx, s.DB, pk, p.UserID) != "admin" {
		writeErr(w, 403, "only a group admin can promote members")
		return
	}
	tid, _, err := s.userID(ctx, in.NoorID)
	if err != nil || s.memberRole(ctx, s.DB, pk, tid) == "" {
		writeErr(w, 404, "not a group member")
		return
	}
	if _, err = s.DB.ExecContext(ctx, "UPDATE hub_group_members SET role='admin' WHERE group_pk=? AND user_id=?", pk, tid); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---- Qurilmalarni boshqarish (Phase 6) ----

func (s *Server) ownDevice(r *http.Request, p principal) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return 0, false
	}
	var uid int64
	if s.DB.QueryRowContext(r.Context(), "SELECT user_id FROM devices WHERE id=?", id).Scan(&uid) != nil || uid != p.UserID {
		return 0, false
	}
	return id, true
}

// approveDevice yangi qurilmani mavjud (tasdiqlangan) qurilma orqali faollashtiradi.
func (s *Server) approveDevice(w http.ResponseWriter, r *http.Request, p principal) {
	id, ok := s.ownDevice(r, p)
	if !ok {
		writeErr(w, 404, "device not found")
		return
	}
	if _, err := s.DB.ExecContext(r.Context(), "UPDATE devices SET approved=1 WHERE id=? AND revoked=0", id); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// revokeDevice qurilmani bekor qiladi: sessiyalari, prekey'lari va navbati o'chiriladi.
func (s *Server) revokeDevice(w http.ResponseWriter, r *http.Request, p principal) {
	id, ok := s.ownDevice(r, p)
	if !ok {
		writeErr(w, 404, "device not found")
		return
	}
	ctx := r.Context()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	var left int
	_ = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM devices WHERE user_id=? AND id<>? AND revoked=0 AND approved=1", p.UserID, id).Scan(&left)
	if left == 0 {
		writeErr(w, 409, "cannot revoke the last active device")
		return
	}
	for _, q := range []string{
		"UPDATE devices SET revoked=1 WHERE id=?",
		"DELETE FROM sessions WHERE device_id=?",
		"DELETE FROM signed_prekeys WHERE device_id=?",
		"DELETE FROM one_time_prekeys WHERE device_id=?",
		"DELETE FROM offline_queue WHERE recipient_device_id=?",
	} {
		if _, err = tx.ExecContext(ctx, q, id); err != nil {
			writeErr(w, 500, "internal error")
			return
		}
	}
	if err = tx.Commit(); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
