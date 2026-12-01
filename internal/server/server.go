package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"noor/internal/auth"
	"noor/internal/database"
	"noor/internal/identity"
)

type Server struct {
	DB         *database.DB
	SessionTTL time.Duration

	// StorageTokenKey is the Hub's Ed25519 private key used to sign
	// short-lived capability tokens for the Storage node. The matching
	// public key is configured on every Storage node. Never leave the Hub.
	StorageTokenKey ed25519.PrivateKey

	// TokenTTL is how long a storage capability token remains valid.
	// Defaults to 1 hour if zero.
	TokenTTL time.Duration

	// UpdateKey is the Ed25519 public key used to verify signed update manifests.
	// Optional; when nil, deploy falls back to StorageTokenKey public key in dev.
	UpdateKey ed25519.PublicKey

	limiter  *limiter
	replay   *replayCache
	fetchLim *limiter
}
type deviceInfo struct {
	Name           string `json:"name"`
	SigningPublic  []byte `json:"signing_public"`
	ExchangePublic []byte `json:"exchange_public"`
}
type registerRequest struct {
	Username    string     `json:"username"`
	Password    string     `json:"password"`
	DisplayName string     `json:"display_name"`
	Device      deviceInfo `json:"device"`
	Signature   []byte     `json:"signature"`
}
type loginRequest struct {
	Username  string     `json:"username"`
	Password  string     `json:"password"`
	Device    deviceInfo `json:"device"`
	Timestamp int64      `json:"timestamp"`
	Signature []byte     `json:"signature"`
}
type response struct {
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
	Token    string `json:"token,omitempty"`
	UserID   int64  `json:"user_id,omitempty"`
	NoorID   string `json:"noor_id,omitempty"`
	DeviceID int64  `json:"device_id,omitempty"`
}

const loginSkew = 60 * time.Second

var usernameRE = regexp.MustCompile(`^[a-zA-Z0-9_]{3,32}$`)

func (s *Server) Handler() http.Handler {
	if s.limiter == nil {
		s.limiter = newLimiter(10, time.Minute)
	}
	s.replay = newReplayCache()
	s.fetchLim = newLimiter(60, time.Minute)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"status": "ok", "service": "noor-server"})
	})
	mux.HandleFunc("POST /v1/register", s.limited(s.register))
	mux.HandleFunc("POST /v1/login", s.limited(s.login))
	mux.HandleFunc("GET /v1/me", s.authed(s.me))
	mux.HandleFunc("POST /v1/logout", s.authed(s.logout))
	mux.HandleFunc("GET /v1/devices", s.authed(s.devices))
	mux.HandleFunc("GET /v1/users/{noor_id}", s.authed(s.lookupUser))
	mux.HandleFunc("POST /v1/contacts/request", s.authed(s.contactRequest))
	mux.HandleFunc("POST /v1/contacts/respond", s.authed(s.contactRespond))
	mux.HandleFunc("POST /v1/contacts/block", s.authed(s.contactBlock))
	mux.HandleFunc("DELETE /v1/contacts/{noor_id}", s.authed(s.contactDelete))
	mux.HandleFunc("GET /v1/contacts", s.authed(s.contactList))
	mux.HandleFunc("POST /v1/groups", s.authed(s.createGroup))
	mux.HandleFunc("GET /v1/groups", s.authed(s.listGroups))
	mux.HandleFunc("GET /v1/groups/{gid}", s.authed(s.getGroup))
	mux.HandleFunc("POST /v1/groups/{gid}/members", s.authed(s.addGroupMember))
	mux.HandleFunc("DELETE /v1/groups/{gid}/members/{noor_id}", s.authed(s.removeGroupMember))
	mux.HandleFunc("POST /v1/groups/{gid}/admins", s.authed(s.promoteGroupAdmin))
	mux.HandleFunc("POST /v1/devices/{id}/approve", s.authed(s.approveDevice))
	mux.HandleFunc("POST /v1/devices/{id}/revoke", s.authed(s.revokeDevice))
	mux.HandleFunc("PUT /v1/prekeys", s.authed(s.putPreKeys))
	mux.HandleFunc("GET /v1/users/{noor_id}/prekeys", s.authed(s.getPreKeys))
	mux.HandleFunc("POST /v1/messages", s.authed(s.sendMessage))
	mux.HandleFunc("GET /v1/messages", s.authed(s.fetchMessages))
	mux.HandleFunc("POST /v1/messages/ack", s.authed(s.ackMessages))
	// Phase 8: Storage capability tokens (put/get) signed by Hub.
	mux.HandleFunc("POST /v1/storage/tokens", s.authed(s.issueStorageToken))
	mux.HandleFunc("GET /v1/storage/pubkey", s.authed(s.storagePubKey))
	// Phase 12: SHOOR admin + signed updates
	mux.HandleFunc("GET /v1/admin/users", s.adminOnly(s.adminListUsers))
	mux.HandleFunc("POST /v1/admin/users/{noor_id}/disable", s.adminOnly(s.adminSetDisabled))
	mux.HandleFunc("GET /v1/admin/devices", s.adminOnly(s.adminListDevices))
	mux.HandleFunc("POST /v1/admin/devices/{id}/revoke", s.adminOnly(s.adminRevokeDevice))
	mux.HandleFunc("GET /v1/admin/audit", s.adminOnly(s.adminAuditLog))
	mux.HandleFunc("GET /v1/admin/status", s.adminOnly(s.adminStatus))
	mux.HandleFunc("GET /v1/updates/{platform}", s.authed(s.listUpdates))
	mux.HandleFunc("POST /v1/admin/updates/deploy", s.adminOnly(s.adminDeployUpdate))
	mux.HandleFunc("POST /v1/admin/updates/rollback", s.adminOnly(s.adminRollbackUpdate))
	mux.HandleFunc("GET /v1/admin/updates/history", s.adminOnly(s.adminUpdateHistory))
	return securityHeaders(mux)
}

func validDevice(d deviceInfo) string {
	n := strings.TrimSpace(d.Name)
	if n == "" || len(n) > 64 {
		return "device name must be 1-64 characters"
	}
	if len(d.SigningPublic) != ed25519.PublicKeySize || len(d.ExchangePublic) != 32 {
		return "invalid device public keys"
	}
	return ""
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var in registerRequest
	if !decode(w, r, &in) {
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	if !usernameRE.MatchString(in.Username) {
		writeErr(w, 400, "username must be 3-32 letters, digits or underscores")
		return
	}
	if len(in.Password) < 12 || len(in.Password) > 1024 {
		writeErr(w, 400, "password must be between 12 and 1024 bytes")
		return
	}
	if len(in.DisplayName) > 80 {
		writeErr(w, 400, "display_name is too long")
		return
	}
	if msg := validDevice(in.Device); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	in.Device.Name = strings.TrimSpace(in.Device.Name)
	if !identity.VerifyRegister(in.Device.SigningPublic, in.Device.ExchangePublic, in.Username, in.Device.Name, in.Signature) {
		writeErr(w, 400, "invalid device proof of possession")
		return
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	tx, err := s.DB.BeginTx(r.Context(), nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(r.Context(), "INSERT INTO users(username,password_hash,display_name) VALUES(?,?,?)", in.Username, hash, in.DisplayName)
	if err != nil {
		writeErr(w, 409, "username is unavailable")
		return
	}
	id, _ := res.LastInsertId()
	// 9-digit sequential NOOR ID (starts from 100000001)
	noorID := fmt.Sprintf("%09d", 100000000+id)
	if _, err = tx.ExecContext(r.Context(), "UPDATE users SET noor_id=? WHERE id=?", noorID, id); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	dres, err := tx.ExecContext(r.Context(), "INSERT INTO devices(user_id,device_name,signing_public_key,exchange_public_key,last_seen_at) VALUES(?,?,?,?,?)",
		id, in.Device.Name, in.Device.SigningPublic, in.Device.ExchangePublic, nowUTC())
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	deviceID, _ := dres.LastInsertId()
	token, err := s.newSession(r.Context(), tx, id, deviceID)
	if err != nil {
		writeErr(w, 500, "could not create session")
		return
	}
	if err = tx.Commit(); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.auditFull(r.Context(), id, noorID, "register", in.Username, "ok", clientIP(r), r.UserAgent())
	writeJSON(w, 201, response{OK: true, Token: token, UserID: id, NoorID: noorID, DeviceID: deviceID})
}

// dummyHash lets login do equal work for unknown users, so response time does
// not reveal whether a username exists.
var dummyHash, _ = auth.HashPassword("noor-dummy-password-for-timing")

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in loginRequest
	if !decode(w, r, &in) {
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	var id int64
	var hash, noorID string
	var disabled int
	err := s.DB.QueryRowContext(r.Context(), "SELECT id,password_hash,disabled,COALESCE(noor_id,'') FROM users WHERE username=? COLLATE NOCASE", in.Username).Scan(&id, &hash, &disabled, &noorID)
	if err != nil {
		auth.VerifyPassword(dummyHash, in.Password)
		writeErr(w, 401, "invalid username or password")
		return
	}
	if !auth.VerifyPassword(hash, in.Password) || disabled != 0 {
		writeErr(w, 401, "invalid username or password")
		return
	}
	if msg := validDevice(in.Device); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	age := time.Since(time.Unix(in.Timestamp, 0))
	if age < -loginSkew || age > loginSkew {
		writeErr(w, 401, "login proof expired; check the device clock")
		return
	}
	if !identity.VerifyLogin(in.Device.SigningPublic, in.Device.ExchangePublic, in.Username, in.Timestamp, in.Signature) {
		writeErr(w, 401, "invalid device proof of possession")
		return
	}
	if !s.replay.first(in.Signature, loginSkew*2) {
		writeErr(w, 401, "login proof already used")
		return
	}
	tx, err := s.DB.BeginTx(r.Context(), nil)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	var deviceID int64
	var revoked int
	err = tx.QueryRowContext(r.Context(), "SELECT id,revoked FROM devices WHERE user_id=? AND signing_public_key=?", id, in.Device.SigningPublic).Scan(&deviceID, &revoked)
	switch {
	case err == sql.ErrNoRows:
		// Yangi qurilma: mavjud tasdiqlangan qurilma /v1/devices/{id}/approve qilmaguncha cheklangan.
		res, e := tx.ExecContext(r.Context(), "INSERT INTO devices(user_id,device_name,signing_public_key,exchange_public_key,last_seen_at,approved) VALUES(?,?,?,?,?,0)",
			id, strings.TrimSpace(in.Device.Name), in.Device.SigningPublic, in.Device.ExchangePublic, nowUTC())
		if e != nil {
			writeErr(w, 500, "internal error")
			return
		}
		deviceID, _ = res.LastInsertId()
	case err != nil:
		writeErr(w, 500, "internal error")
		return
	case revoked != 0:
		writeErr(w, 403, "this device has been revoked")
		return
	}
	token, err := s.newSession(r.Context(), tx, id, deviceID)
	if err != nil {
		writeErr(w, 500, "could not create session")
		return
	}
	if err = tx.Commit(); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	s.auditFull(r.Context(), id, noorID, "login", in.Username, "ok", clientIP(r), r.UserAgent())
	writeJSON(w, 200, response{OK: true, Token: token, UserID: id, NoorID: noorID, DeviceID: deviceID})
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *Server) newSession(ctx context.Context, db execer, userID, deviceID int64) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(token))
	ttl := s.SessionTTL
	if ttl <= 0 {
		ttl = time.Hour
	}
	_, err := db.ExecContext(ctx, "INSERT INTO sessions(user_id,device_id,token_hash,expires_at) VALUES(?,?,?,?)", userID, deviceID, sum[:], time.Now().UTC().Add(ttl).Format(time.RFC3339))
	return token, err
}

func nowUTC() string { return time.Now().UTC().Format(time.RFC3339) }

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		writeErr(w, 400, "invalid JSON request")
		return false
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		writeErr(w, 400, "request must contain exactly one JSON object")
		return false
	}
	return true
}
func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, response{OK: false, Error: msg})
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
