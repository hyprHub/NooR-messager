package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"noor/internal/database"
	"noor/internal/identity"
	"noor/internal/updater"
)

const testPass = "very-long-test-password"

func newTestServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	db, err := database.Open(filepath.Join(t.TempDir(), "db.sqlite"), 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err = db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{DB: db, StorageTokenKey: priv, TokenTTL: time.Hour}
	return s, s.Handler()
}

func call(h http.Handler, method, path, token string, body any) (*httptest.ResponseRecorder, response) {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, path, rd)
	r.RemoteAddr = "192.0.2.1:1234"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out response
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func dev(id *identity.Identity, name string) deviceInfo {
	return deviceInfo{Name: name, SigningPublic: id.SigningPublic, ExchangePublic: id.ExchangePublic.Bytes()}
}

func regReq(id *identity.Identity, user string) registerRequest {
	return registerRequest{Username: user, Password: testPass, DisplayName: "T", Device: dev(id, "laptop"), Signature: id.SignRegister(user, "laptop")}
}

func loginReq(id *identity.Identity, user, name string, ts int64) loginRequest {
	return loginRequest{Username: user, Password: testPass, Device: dev(id, name), Timestamp: ts, Signature: id.SignLogin(user, ts)}
}

func mustID(t *testing.T) *identity.Identity {
	t.Helper()
	id, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRegisterAssignsNoorIDAndDevice(t *testing.T) {
	_, h := newTestServer(t)
	id := mustID(t)
	w, got := call(h, "POST", "/v1/register", "", regReq(id, "tester_01"))
	if w.Code != 201 || !got.OK || got.Token == "" || got.NoorID != "NOOR-000001" || got.DeviceID == 0 {
		t.Fatalf("register: %d %s", w.Code, w.Body.String())
	}
	_, got2 := call(h, "POST", "/v1/register", "", regReq(mustID(t), "tester_02"))
	if got2.NoorID != "NOOR-000002" {
		t.Fatalf("second id = %q", got2.NoorID)
	}
	w, _ = call(h, "GET", "/v1/me", got.Token, nil)
	var me map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &me)
	if w.Code != 200 || me["noor_id"] != "NOOR-000001" || me["username"] != "tester_01" {
		t.Fatalf("me: %d %s", w.Code, w.Body.String())
	}
}

func TestRegisterValidation(t *testing.T) {
	_, h := newTestServer(t)
	id := mustID(t)
	bad := regReq(id, "tester_01")
	bad.Signature = mustID(t).SignRegister("tester_01", "laptop") // wrong key
	if w, _ := call(h, "POST", "/v1/register", "", bad); w.Code != 400 {
		t.Fatalf("forged proof accepted: %d", w.Code)
	}
	short := regReq(id, "tester_01")
	short.Password = "short"
	if w, _ := call(h, "POST", "/v1/register", "", short); w.Code != 400 {
		t.Fatalf("short password accepted: %d", w.Code)
	}
	nokeys := regReq(id, "tester_01")
	nokeys.Device.SigningPublic = nil
	if w, _ := call(h, "POST", "/v1/register", "", nokeys); w.Code != 400 {
		t.Fatalf("missing keys accepted: %d", w.Code)
	}
	if w, _ := call(h, "POST", "/v1/register", "", regReq(id, "tester_01")); w.Code != 201 {
		t.Fatalf("valid register failed: %d", w.Code)
	}
	if w, _ := call(h, "POST", "/v1/register", "", regReq(mustID(t), "TESTER_01")); w.Code != 409 {
		t.Fatalf("duplicate (case-insensitive) username accepted: %d", w.Code)
	}
}

func TestLoginKnownAndNewDevice(t *testing.T) {
	_, h := newTestServer(t)
	id := mustID(t)
	call(h, "POST", "/v1/register", "", regReq(id, "tester_01"))
	now := time.Now().Unix()
	w, a := call(h, "POST", "/v1/login", "", loginReq(id, "tester_01", "laptop", now))
	if w.Code != 200 || a.DeviceID != 1 {
		t.Fatalf("known-device login: %d %s", w.Code, w.Body.String())
	}
	id2 := mustID(t)
	w, b := call(h, "POST", "/v1/login", "", loginReq(id2, "tester_01", "phone", now))
	if w.Code != 200 || b.DeviceID != 2 {
		t.Fatalf("new-device login: %d %s", w.Code, w.Body.String())
	}
	w, _ = call(h, "GET", "/v1/devices", b.Token, nil)
	var list struct {
		Devices []struct {
			Name    string
			Current bool
		}
	}
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	if len(list.Devices) != 2 || !list.Devices[1].Current || list.Devices[0].Current {
		t.Fatalf("devices: %s", w.Body.String())
	}
}

func TestLoginRejections(t *testing.T) {
	_, h := newTestServer(t)
	id := mustID(t)
	call(h, "POST", "/v1/register", "", regReq(id, "tester_01"))
	now := time.Now().Unix()

	wrongPw := loginReq(id, "tester_01", "laptop", now)
	wrongPw.Password = "another-long-password"
	if w, _ := call(h, "POST", "/v1/login", "", wrongPw); w.Code != 401 {
		t.Fatalf("wrong password: %d", w.Code)
	}
	if w, _ := call(h, "POST", "/v1/login", "", loginReq(id, "nobody_x", "laptop", now)); w.Code != 401 {
		t.Fatalf("unknown user: %d", w.Code)
	}
	if w, _ := call(h, "POST", "/v1/login", "", loginReq(id, "tester_01", "laptop", now-3600)); w.Code != 401 {
		t.Fatalf("stale timestamp: %d", w.Code)
	}
	forged := loginReq(id, "tester_01", "laptop", now)
	forged.Signature = mustID(t).SignLogin("tester_01", now)
	if w, _ := call(h, "POST", "/v1/login", "", forged); w.Code != 401 {
		t.Fatalf("forged proof: %d", w.Code)
	}
	ok := loginReq(id, "tester_01", "laptop", now)
	if w, _ := call(h, "POST", "/v1/login", "", ok); w.Code != 200 {
		t.Fatalf("valid login: %d", w.Code)
	}
	if w, _ := call(h, "POST", "/v1/login", "", ok); w.Code != 401 {
		t.Fatalf("replayed login proof accepted: %d", w.Code)
	}
}

func TestRevokedDeviceAndDisabledUser(t *testing.T) {
	s, h := newTestServer(t)
	id := mustID(t)
	_, reg := call(h, "POST", "/v1/register", "", regReq(id, "tester_01"))
	if _, err := s.DB.Exec("UPDATE devices SET revoked=1 WHERE id=?", reg.DeviceID); err != nil {
		t.Fatal(err)
	}
	if w, _ := call(h, "GET", "/v1/me", reg.Token, nil); w.Code != 401 {
		t.Fatalf("session of revoked device still valid: %d", w.Code)
	}
	if w, _ := call(h, "POST", "/v1/login", "", loginReq(id, "tester_01", "laptop", time.Now().Unix())); w.Code != 403 {
		t.Fatalf("revoked device login: %d", w.Code)
	}
	id2 := mustID(t)
	_, other := call(h, "POST", "/v1/register", "", regReq(id2, "tester_02"))
	s.DB.Exec("UPDATE users SET disabled=1 WHERE id=?", other.UserID)
	if w, _ := call(h, "GET", "/v1/me", other.Token, nil); w.Code != 401 {
		t.Fatalf("disabled user session valid: %d", w.Code)
	}
}

func TestSessionLifecycle(t *testing.T) {
	s, h := newTestServer(t)
	_, reg := call(h, "POST", "/v1/register", "", regReq(mustID(t), "tester_01"))
	if w, _ := call(h, "GET", "/v1/me", "", nil); w.Code != 401 {
		t.Fatalf("no token: %d", w.Code)
	}
	if w, _ := call(h, "GET", "/v1/me", "00"+reg.Token[2:], nil); w.Code != 401 {
		t.Fatalf("wrong token: %d", w.Code)
	}
	s.DB.Exec("UPDATE sessions SET expires_at=?", time.Now().Add(-time.Minute).UTC().Format(time.RFC3339))
	if w, _ := call(h, "GET", "/v1/me", reg.Token, nil); w.Code != 401 {
		t.Fatalf("expired session valid: %d", w.Code)
	}
	_, reg2 := call(h, "POST", "/v1/login", "", loginReq(mustID(t), "tester_01", "pc", time.Now().Unix()))
	if w, _ := call(h, "POST", "/v1/logout", reg2.Token, nil); w.Code != 200 {
		t.Fatalf("logout: %d", w.Code)
	}
	if w, _ := call(h, "GET", "/v1/me", reg2.Token, nil); w.Code != 401 {
		t.Fatalf("token valid after logout: %d", w.Code)
	}
}

func TestRateLimit(t *testing.T) {
	_, h := newTestServer(t)
	var last int
	for i := 0; i < 12; i++ {
		w, _ := call(h, "POST", "/v1/login", "", loginReq(mustID(t), "nobody_x", "x", time.Now().Unix()))
		last = w.Code
	}
	if last != 429 {
		t.Fatalf("expected 429 after burst, got %d", last)
	}
}

func TestHealth(t *testing.T) {
	_, h := newTestServer(t)
	if w, _ := call(h, "GET", "/healthz", "", nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func TestRejectsTrailingJSON(t *testing.T) {
	_, h := newTestServer(t)
	r := httptest.NewRequest(http.MethodPost, "/v1/register", bytes.NewBufferString(`{"username":"tester_02"} {}`))
	r.RemoteAddr = "192.0.2.9:1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestStorageTokenPutAndGet(t *testing.T) {
	s, h := newTestServer(t)
	idA := mustID(t)
	idB := mustID(t)
	// Register two users
	w, a := call(h, "POST", "/v1/register", "", regReq(idA, "alice_st"))
	if w.Code != 201 || !a.OK {
		t.Fatalf("reg A: %s", w.Body.String())
	}
	w, b := call(h, "POST", "/v1/register", "", regReq(idB, "bob_st"))
	if w.Code != 201 || !b.OK {
		t.Fatalf("reg B: %s", w.Body.String())
	}
	fileID := "0123456789abcdef0123456789abcdef"

	// Alice can get a put token
	w, _ = call(h, "POST", "/v1/storage/tokens", a.Token, map[string]any{
		"file_id": fileID, "scope": "put",
	})
	var putResp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &putResp)
	if w.Code != 200 || putResp["ok"] != true || putResp["token"] == nil || putResp["token"] == "" {
		t.Fatalf("put token: %d %s", w.Code, w.Body.String())
	}

	// Bob cannot get a get token for Alice's file yet (no contact)
	w, _ = call(h, "POST", "/v1/storage/tokens", b.Token, map[string]any{
		"file_id": fileID, "scope": "get", "owner_noor_id": a.NoorID,
	})
	if w.Code != 403 {
		t.Fatalf("expected 403 without contact, got %d %s", w.Code, w.Body.String())
	}

	// Establish contact: A requests B, B accepts
	w, _ = call(h, "POST", "/v1/contacts/request", a.Token, map[string]any{"noor_id": b.NoorID})
	if w.Code != 200 {
		t.Fatalf("contact request: %d %s", w.Code, w.Body.String())
	}
	w, _ = call(h, "POST", "/v1/contacts/respond", b.Token, map[string]any{"noor_id": a.NoorID, "accept": true})
	if w.Code != 200 {
		t.Fatalf("contact accept: %d %s", w.Code, w.Body.String())
	}

	// Now Bob can get a get token
	w, _ = call(h, "POST", "/v1/storage/tokens", b.Token, map[string]any{
		"file_id": fileID, "scope": "get", "owner_noor_id": a.NoorID,
	})
	var getResp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &getResp)
	if w.Code != 200 || getResp["ok"] != true {
		t.Fatalf("get token after contact: %d %s", w.Code, w.Body.String())
	}

	// Pubkey endpoint
	w, _ = call(h, "GET", "/v1/storage/pubkey", a.Token, nil)
	if w.Code != 200 {
		t.Fatalf("pubkey: %d %s", w.Code, w.Body.String())
	}

	// Invalid file id
	w, _ = call(h, "POST", "/v1/storage/tokens", a.Token, map[string]any{
		"file_id": "bad", "scope": "put",
	})
	if w.Code != 400 {
		t.Fatalf("bad file_id: %d", w.Code)
	}
	_ = s // keep compiler happy if unused
}

func TestSHOORAdminAndUpdates(t *testing.T) {
	s, h := newTestServer(t)
	// Register two users
	idA := mustID(t)
	idB := mustID(t)
	w, a := call(h, "POST", "/v1/register", "", regReq(idA, "shoor_admin"))
	if w.Code != 201 {
		t.Fatalf("reg admin: %s", w.Body.String())
	}
	w, b := call(h, "POST", "/v1/register", "", regReq(idB, "normal_user"))
	if w.Code != 201 {
		t.Fatalf("reg user: %s", w.Body.String())
	}
	// Promote first user to super_admin
	if _, err := s.DB.Exec(`UPDATE users SET role='super_admin' WHERE id=?`, a.UserID); err != nil {
		t.Fatal(err)
	}
	// Non-admin blocked
	w, _ = call(h, "GET", "/v1/admin/status", b.Token, nil)
	if w.Code != 403 {
		t.Fatalf("expected 403 for non-admin, got %d %s", w.Code, w.Body.String())
	}
	// Admin status
	w, _ = call(h, "GET", "/v1/admin/status", a.Token, nil)
	if w.Code != 200 {
		t.Fatalf("status: %d %s", w.Code, w.Body.String())
	}
	// List users
	w, _ = call(h, "GET", "/v1/admin/users", a.Token, nil)
	if w.Code != 200 {
		t.Fatalf("users: %d %s", w.Code, w.Body.String())
	}
	// Disable normal user
	w, _ = call(h, "POST", "/v1/admin/users/"+b.NoorID+"/disable", a.Token, map[string]any{"disabled": true})
	if w.Code != 200 {
		t.Fatalf("disable: %d %s", w.Code, w.Body.String())
	}
	// Disabled user cannot call API
	w, _ = call(h, "GET", "/v1/me", b.Token, nil)
	if w.Code != 401 {
		t.Fatalf("disabled user should be 401, got %d", w.Code)
	}
	// Audit log
	w, _ = call(h, "GET", "/v1/admin/audit", a.Token, nil)
	if w.Code != 200 {
		t.Fatalf("audit: %d %s", w.Code, w.Body.String())
	}
	// Signed update deploy
	pub := s.StorageTokenKey.Public().(ed25519.PublicKey)
	// sign with storage private (dev fallback uses same key)
	sum := sha256.Sum256([]byte("binary"))
	m := updater.Manifest{
		Version:  "9.9.9",
		Platform: "linux-amd64",
		SHA256:   hex.EncodeToString(sum[:]),
		Notes:    "test deploy",
	}
	if err := updater.SignManifest(s.StorageTokenKey, &m); err != nil {
		t.Fatal(err)
	}
	_ = pub
	w, _ = call(h, "POST", "/v1/admin/updates/deploy", a.Token, m)
	if w.Code != 200 {
		t.Fatalf("deploy: %d %s", w.Code, w.Body.String())
	}
	w, _ = call(h, "GET", "/v1/updates/linux-amd64", a.Token, nil)
	if w.Code != 200 {
		t.Fatalf("list updates: %d %s", w.Code, w.Body.String())
	}
	w, _ = call(h, "GET", "/v1/admin/updates/history", a.Token, nil)
	if w.Code != 200 {
		t.Fatalf("history: %d %s", w.Code, w.Body.String())
	}
}
