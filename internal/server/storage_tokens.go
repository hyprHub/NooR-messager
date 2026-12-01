package server

import (
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"noor/internal/storage"
)

// POST /v1/storage/tokens
// Body: {"file_id":"...","scope":"put"|"get","owner_noor_id":"..."}
func (s *Server) issueStorageToken(w http.ResponseWriter, r *http.Request, p principal) {
	var in struct {
		FileID      string `json:"file_id"`
		Scope       string `json:"scope"`
		OwnerNoorID string `json:"owner_noor_id"`
	}
	if !decode(w, r, &in) {
		return
	}
	in.FileID = strings.TrimSpace(in.FileID)
	in.Scope = strings.TrimSpace(in.Scope)
	in.OwnerNoorID = strings.TrimSpace(in.OwnerNoorID)

	if len(in.FileID) != 32 || !isHex(in.FileID) {
		writeErr(w, 400, "file_id must be 32 hex characters")
		return
	}
	if in.Scope != storage.ScopePut && in.Scope != storage.ScopeGet {
		writeErr(w, 400, "scope must be put or get")
		return
	}
	if len(s.StorageTokenKey) != ed25519.PrivateKeySize {
		writeErr(w, 500, "storage token key not configured")
		return
	}

	subject := p.NoorID
	if in.Scope == storage.ScopeGet {
		if in.OwnerNoorID == "" {
			writeErr(w, 400, "owner_noor_id required for get scope")
			return
		}
		if in.OwnerNoorID != p.NoorID {
			var peerUID int64
			err := s.DB.QueryRowContext(r.Context(),
				`SELECT id FROM users WHERE noor_id=?`, in.OwnerNoorID).Scan(&peerUID)
			if err != nil {
				writeErr(w, 403, "not allowed")
				return
			}
			var n int
			err = s.DB.QueryRowContext(r.Context(), `
				SELECT COUNT(1) FROM hub_contacts
				WHERE user_id=? AND peer_user_id=? AND status='accepted'`,
				p.UserID, peerUID).Scan(&n)
			if err != nil || n == 0 {
				writeErr(w, 403, "not allowed")
				return
			}
		}
		subject = in.OwnerNoorID
	}

	ttl := s.TokenTTL
	if ttl <= 0 {
		ttl = time.Hour
	}
	exp := time.Now().Add(ttl).Unix()
	claims := storage.Claims{
		FileID:  in.FileID,
		Scope:   in.Scope,
		Subject: subject,
		Expires: exp,
	}
	token := storage.SignToken(s.StorageTokenKey, claims)
	writeJSON(w, 200, map[string]any{
		"ok":     true,
		"token":  token,
		"expiry": exp,
	})
}

// GET /v1/storage/pubkey
func (s *Server) storagePubKey(w http.ResponseWriter, r *http.Request, p principal) {
	if len(s.StorageTokenKey) != ed25519.PrivateKeySize {
		writeErr(w, 500, "storage token key not configured")
		return
	}
	pub := s.StorageTokenKey.Public().(ed25519.PublicKey)
	writeJSON(w, 200, map[string]any{
		"ok":     true,
		"pubkey": hex.EncodeToString(pub),
	})
}

func isHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
