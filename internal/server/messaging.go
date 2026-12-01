package server

import (
	"database/sql"
	"net/http"
	"strconv"

	"noor/internal/protocol"
)

const (
	maxOneTimeKeys    = 200 // bitta qurilma uchun saqlanadigan maksimal bir martalik kalitlar
	maxPayloadBytes   = 64 << 10
	maxQueuePerDevice = 10000
)

type signedPreKeyIn struct {
	ID        uint32 `json:"id"`
	Public    []byte `json:"public"`
	Signature []byte `json:"signature"`
}

type oneTimeIn struct {
	ID     uint32 `json:"id"`
	Public []byte `json:"public"`
}

type prekeysRequest struct {
	Signed  signedPreKeyIn `json:"signed"`
	OneTime []oneTimeIn    `json:"one_time"`
}

// putPreKeys qurilmaning prekey'larini qabul qiladi. Imzo qurilmaning
// serverda saqlangan identity kalitlari bilan tekshiriladi.
func (s *Server) putPreKeys(w http.ResponseWriter, r *http.Request, p principal) {
	var in prekeysRequest
	if !decode(w, r, &in) {
		return
	}
	if in.Signed.ID == 0 || len(in.OneTime) > 100 {
		writeErr(w, 400, "invalid prekey upload")
		return
	}
	var sign, dh []byte
	if err := s.DB.QueryRowContext(r.Context(), "SELECT signing_public_key,exchange_public_key FROM devices WHERE id=?", p.DeviceID).Scan(&sign, &dh); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	b := protocol.PreKeyBundle{IdentitySign: sign, IdentityDH: dh, SignedPreKeyID: in.Signed.ID, SignedPreKey: in.Signed.Public, SignedPreKeySig: in.Signed.Signature}
	if err := b.Verify(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	for _, k := range in.OneTime {
		if k.ID == 0 || len(k.Public) != 32 {
			writeErr(w, 400, "invalid one-time prekey")
			return
		}
	}
	tx, err := s.DB.BeginTx(r.Context(), nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(r.Context(), `INSERT INTO signed_prekeys(device_id,key_id,public_key,signature,updated_at) VALUES(?,?,?,?,?)
 ON CONFLICT(device_id) DO UPDATE SET key_id=excluded.key_id,public_key=excluded.public_key,signature=excluded.signature,updated_at=excluded.updated_at`,
		p.DeviceID, in.Signed.ID, in.Signed.Public, in.Signed.Signature, nowUTC()); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	var have int
	_ = tx.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM one_time_prekeys WHERE device_id=?", p.DeviceID).Scan(&have)
	if have+len(in.OneTime) > maxOneTimeKeys {
		writeErr(w, 400, "too many one-time prekeys stored")
		return
	}
	for _, k := range in.OneTime {
		if _, err = tx.ExecContext(r.Context(), "INSERT OR IGNORE INTO one_time_prekeys(device_id,key_id,public_key) VALUES(?,?,?)", p.DeviceID, k.ID, k.Public); err != nil {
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

type deviceBundle struct {
	DeviceID int64                 `json:"device_id"`
	Bundle   protocol.PreKeyBundle `json:"bundle"`
}

// getPreKeys foydalanuvchining faol qurilmalari uchun bundle qaytaradi va
// har biridan bitta bir martalik kalitni atomik tarzda sarflaydi.
func (s *Server) getPreKeys(w http.ResponseWriter, r *http.Request, p principal) {
	if !s.fetchLim.allow(strconv.FormatInt(p.UserID, 10)) {
		writeErr(w, 429, "too many requests")
		return
	}
	noorID := r.PathValue("noor_id")
	tid, _, err := s.userID(r.Context(), noorID)
	if err != nil {
		writeErr(w, 404, "user not found")
		return
	}
	if !s.canReach(r.Context(), p.UserID, tid) {
		writeErr(w, 403, "recipient is not an accepted contact")
		return
	}
	tx, err := s.DB.BeginTx(r.Context(), nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(r.Context(), `SELECT d.id,d.signing_public_key,d.exchange_public_key,sp.key_id,sp.public_key,sp.signature
 FROM users u JOIN devices d ON d.user_id=u.id JOIN signed_prekeys sp ON sp.device_id=d.id
 WHERE u.noor_id=? AND u.disabled=0 AND d.revoked=0 AND d.approved=1 ORDER BY d.id`, noorID)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	out := []deviceBundle{}
	for rows.Next() {
		var db deviceBundle
		b := &db.Bundle
		if err = rows.Scan(&db.DeviceID, &b.IdentitySign, &b.IdentityDH, &b.SignedPreKeyID, &b.SignedPreKey, &b.SignedPreKeySig); err != nil {
			rows.Close()
			writeErr(w, 500, "internal error")
			return
		}
		out = append(out, db)
	}
	rows.Close()
	for i := range out {
		var rowID int64
		b := &out[i].Bundle
		err = tx.QueryRowContext(r.Context(), "SELECT id,key_id,public_key FROM one_time_prekeys WHERE device_id=? ORDER BY id LIMIT 1", out[i].DeviceID).Scan(&rowID, &b.OneTimePreKeyID, &b.OneTimePreKey)
		if err == sql.ErrNoRows {
			continue // bir martalik kalit tugagan: X3DH uni ishlatmasdan ham ishlaydi
		}
		if err != nil {
			writeErr(w, 500, "internal error")
			return
		}
		if _, err = tx.ExecContext(r.Context(), "DELETE FROM one_time_prekeys WHERE id=?", rowID); err != nil {
			writeErr(w, 500, "internal error")
			return
		}
	}
	if err = tx.Commit(); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "devices": out})
}

type sendRequest struct {
	ToNoorID    string `json:"to_noor_id"`
	ToDeviceID  int64  `json:"to_device_id"`
	ClientMsgID string `json:"client_msg_id"`
	GroupID     string `json:"group_id"`
	Payload     []byte `json:"payload"`
}

// sendMessage shifrlangan konvertni qabul qiluvchi qurilma navbatiga qo'yadi.
// Takroriy (qurilma, client_msg_id) juftligi bir marta saqlanadi.
func (s *Server) sendMessage(w http.ResponseWriter, r *http.Request, p principal) {
	var in sendRequest
	if !decode(w, r, &in) {
		return
	}
	if l := len(in.ClientMsgID); l < 8 || l > 64 {
		writeErr(w, 400, "client_msg_id must be 8-64 characters")
		return
	}
	if len(in.Payload) == 0 || len(in.Payload) > maxPayloadBytes {
		writeErr(w, 400, "payload must be 1-65536 bytes")
		return
	}
	var toUser int64
	err := s.DB.QueryRowContext(r.Context(), `SELECT u.id FROM devices d JOIN users u ON u.id=d.user_id
 WHERE d.id=? AND u.noor_id=? AND u.disabled=0 AND d.revoked=0 AND d.approved=1`, in.ToDeviceID, in.ToNoorID).Scan(&toUser)
	if err != nil {
		writeErr(w, 404, "recipient device not found")
		return
	}
	if toUser != p.UserID {
		if in.GroupID != "" {
			if len(in.GroupID) > 32 || !s.inGroup(r.Context(), in.GroupID, p.UserID) || !s.inGroup(r.Context(), in.GroupID, toUser) {
				writeErr(w, 403, "sender and recipient must both be group members")
				return
			}
		} else if !s.accepted(r.Context(), p.UserID, toUser) {
			writeErr(w, 403, "recipient is not an accepted contact")
			return
		}
	}
	var queued int
	_ = s.DB.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM offline_queue WHERE recipient_device_id=?", in.ToDeviceID).Scan(&queued)
	if queued >= maxQueuePerDevice {
		writeErr(w, 429, "recipient queue is full")
		return
	}
	res, err := s.DB.ExecContext(r.Context(), `INSERT OR IGNORE INTO offline_queue(recipient_device_id,sender_noor_id,sender_device_id,client_msg_id,payload,created_at,group_id)
 VALUES(?,?,?,?,?,?,?)`, in.ToDeviceID, p.NoorID, p.DeviceID, in.ClientMsgID, in.Payload, nowUTC(), in.GroupID)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	n, _ := res.RowsAffected()
	id, _ := res.LastInsertId()
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "duplicate": n == 0})
}

type inbound struct {
	ID             int64  `json:"id"`
	SenderNoorID   string `json:"sender_noor_id"`
	SenderDeviceID int64  `json:"sender_device_id"`
	ClientMsgID    string `json:"client_msg_id"`
	GroupID        string `json:"group_id"`
	Payload        []byte `json:"payload"`
	CreatedAt      string `json:"created_at"`
}

// fetchMessages joriy qurilmaning navbatidagi xabarlarni (id > after) qaytaradi.
func (s *Server) fetchMessages(w http.ResponseWriter, r *http.Request, p principal) {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	rows, err := s.DB.QueryContext(r.Context(), `SELECT id,sender_noor_id,sender_device_id,client_msg_id,payload,created_at,group_id
 FROM offline_queue WHERE recipient_device_id=? AND id>? ORDER BY id LIMIT 100`, p.DeviceID, after)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	out := []inbound{}
	for rows.Next() {
		var m inbound
		if err = rows.Scan(&m.ID, &m.SenderNoorID, &m.SenderDeviceID, &m.ClientMsgID, &m.Payload, &m.CreatedAt, &m.GroupID); err != nil {
			writeErr(w, 500, "internal error")
			return
		}
		out = append(out, m)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "messages": out})
}

type ackRequest struct {
	IDs []int64 `json:"ids"`
}

// ackMessages yetkazilgan xabarlarni navbatdan o'chiradi (faqat o'z qurilmasiniki).
func (s *Server) ackMessages(w http.ResponseWriter, r *http.Request, p principal) {
	var in ackRequest
	if !decode(w, r, &in) {
		return
	}
	if len(in.IDs) == 0 || len(in.IDs) > 500 {
		writeErr(w, 400, "ids must contain 1-500 items")
		return
	}
	tx, err := s.DB.BeginTx(r.Context(), nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	var removed int64
	for _, id := range in.IDs {
		res, err := tx.ExecContext(r.Context(), "DELETE FROM offline_queue WHERE id=? AND recipient_device_id=?", id, p.DeviceID)
		if err != nil {
			writeErr(w, 500, "internal error")
			return
		}
		n, _ := res.RowsAffected()
		removed += n
	}
	if err = tx.Commit(); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "removed": removed})
}
