package storage

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type env struct {
	t    *testing.T
	st   *Store
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	ts   *httptest.Server
	now  time.Time
}

func newEnv(t *testing.T, mutate func(*Config)) *env {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	cfg := DefaultConfig(t.TempDir())
	if mutate != nil {
		mutate(&cfg)
	}
	st, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, st: st, pub: pub, priv: priv, now: time.Now()}
	srv := NewServer(st, pub, nil, 0)
	srv.Now = func() time.Time { return e.now }
	e.ts = httptest.NewServer(srv.Handler())
	t.Cleanup(e.ts.Close)
	return e
}

func (e *env) tok(id, scope, sub string, ttl time.Duration) string {
	return SignToken(e.priv, Claims{FileID: id, Scope: scope, Subject: sub, Expires: e.now.Add(ttl).Unix()})
}

func (e *env) do(method, path, tok string, body []byte) (int, []byte) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.ts.URL+path, bytes.NewReader(body))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

const id1 = "0123456789abcdef0123456789abcdef"

func decl(chunks ...[]byte) ([][]byte, []int64) {
	var hs [][]byte
	var ss []int64
	for _, c := range chunks {
		h := sha256.Sum256(c)
		hs = append(hs, h[:])
		ss = append(ss, int64(len(c)))
	}
	return hs, ss
}

func initBody(hs [][]byte, ss []int64) []byte {
	b, _ := json.Marshal(map[string]any{"chunk_hashes": hs, "chunk_sizes": ss})
	return b
}

func TestTokenVerification(t *testing.T) {
	e := newEnv(t, nil)
	good := e.tok(id1, ScopePut, "NOOR-000001", time.Minute)
	if _, err := VerifyToken(e.pub, good, e.now); err != nil {
		t.Fatal(err)
	}
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	forged := SignToken(otherPriv, Claims{FileID: id1, Scope: ScopePut, Subject: "x", Expires: e.now.Add(time.Hour).Unix()})
	payload, sig, _ := strings.Cut(good, ".")
	tamperedPayload := SignToken(e.priv, Claims{FileID: id1, Scope: ScopePut, Subject: "x", Expires: e.now.Add(time.Hour).Unix()})
	tp, _, _ := strings.Cut(tamperedPayload, ".")
	cases := map[string]string{
		"expired":      e.tok(id1, ScopePut, "x", -time.Second),
		"forged":       forged,
		"swapped body": tp + "." + sig,
		"bad scope":    SignToken(e.priv, Claims{FileID: id1, Scope: "admin", Subject: "x", Expires: e.now.Add(time.Hour).Unix()}),
		"bad id":       SignToken(e.priv, Claims{FileID: "../x", Scope: ScopePut, Subject: "x", Expires: e.now.Add(time.Hour).Unix()}),
		"no subject":   SignToken(e.priv, Claims{FileID: id1, Scope: ScopePut, Expires: e.now.Add(time.Hour).Unix()}),
		"garbage":      "abc",
		"empty":        "",
		"no sig":       payload,
		"huge":         strings.Repeat("A", 2000) + "." + sig,
	}
	for name, tok := range cases {
		if _, err := VerifyToken(e.pub, tok, e.now); err == nil {
			t.Errorf("%s: token accepted", name)
		}
	}
	if _, err := VerifyToken(otherPub, good, e.now); err == nil {
		t.Error("token verified under the wrong Hub key")
	}
}

func TestAuthorisationMatrix(t *testing.T) {
	e := newEnv(t, nil)
	hs, ss := decl([]byte("hello"))
	body := initBody(hs, ss)
	put := e.tok(id1, ScopePut, "alice", time.Minute)
	get := e.tok(id1, ScopeGet, "bob", time.Minute)
	otherFile := e.tok("ffffffffffffffffffffffffffffffff", ScopePut, "alice", time.Minute)

	if c, _ := e.do("POST", "/v1/blobs/"+id1, "", body); c != 401 {
		t.Errorf("no token: %d", c)
	}
	if c, _ := e.do("POST", "/v1/blobs/"+id1, e.tok(id1, ScopePut, "a", -time.Minute), body); c != 401 {
		t.Errorf("expired token: %d", c)
	}
	if c, _ := e.do("POST", "/v1/blobs/"+id1, get, body); c != 403 {
		t.Errorf("get scope must not init: %d", c)
	}
	if c, _ := e.do("POST", "/v1/blobs/"+id1, otherFile, body); c != 403 {
		t.Errorf("token for another file: %d", c)
	}
	if c, _ := e.do("POST", "/v1/blobs/not-an-id", put, body); c != 400 {
		t.Errorf("bad id: %d", c)
	}
	if c, _ := e.do("POST", "/v1/blobs/"+id1, put, body); c != 200 {
		t.Fatalf("init: %d", c)
	}
	// Another holder of a put token for the same file cannot take it over.
	if c, _ := e.do("POST", "/v1/blobs/"+id1, e.tok(id1, ScopePut, "mallory", time.Minute), body); c != 403 {
		t.Errorf("foreign owner init: %d", c)
	}
	if c, _ := e.do("PUT", "/v1/blobs/"+id1+"/chunks/0", e.tok(id1, ScopePut, "mallory", time.Minute), []byte("hello")); c != 403 {
		t.Errorf("foreign owner put: %d", c)
	}
	if c, _ := e.do("DELETE", "/v1/blobs/"+id1, e.tok(id1, ScopePut, "mallory", time.Minute), nil); c != 403 {
		t.Errorf("foreign owner delete: %d", c)
	}
	// Downloads are refused until the owner completes the blob.
	if c, _ := e.do("GET", "/v1/blobs/"+id1+"/chunks/0", get, nil); c != 409 {
		t.Errorf("get before complete: %d", c)
	}
	if c, _ := e.do("PUT", "/v1/blobs/"+id1+"/chunks/0", put, []byte("hello")); c != 200 {
		t.Fatalf("put: %d", c)
	}
	if c, _ := e.do("POST", "/v1/blobs/"+id1+"/complete", put, nil); c != 200 {
		t.Fatalf("complete: %d", c)
	}
	if c, b := e.do("GET", "/v1/blobs/"+id1+"/chunks/0", get, nil); c != 200 || string(b) != "hello" {
		t.Fatalf("get: %d %q", c, b)
	}
	if c, _ := e.do("GET", "/v1/blobs/"+id1+"/chunks/0", put, nil); c != 403 {
		t.Errorf("put scope must not download: %d", c)
	}
	if c, _ := e.do("PUT", "/v1/blobs/"+id1+"/chunks/0", put, []byte("hello")); c != 409 {
		t.Errorf("put after complete: %d", c)
	}
	if c, _ := e.do("GET", "/v1/blobs/"+id1, get, nil); c != 200 {
		t.Errorf("status with get scope: %d", c)
	}
}

func TestChunkValidation(t *testing.T) {
	e := newEnv(t, nil)
	hs, ss := decl([]byte("aaaa"), []byte("bbbb"))
	put := e.tok(id1, ScopePut, "alice", time.Minute)
	e.do("POST", "/v1/blobs/"+id1, put, initBody(hs, ss))
	path := "/v1/blobs/" + id1 + "/chunks/"
	cases := []struct {
		name string
		n    string
		body string
		want int
	}{
		{"wrong content", "0", "xxxx", 422},
		{"swapped chunk", "0", "bbbb", 422},
		{"too short", "0", "aaa", 400},
		{"too long", "0", "aaaaa", 400},
		{"out of range", "2", "aaaa", 400},
		{"negative", "-1", "aaaa", 400},
		{"not a number", "x", "aaaa", 400},
		{"ok", "0", "aaaa", 200},
		{"idempotent", "0", "aaaa", 200},
	}
	for _, c := range cases {
		if got, _ := e.do("PUT", path+c.n, put, []byte(c.body)); got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}
	// Incomplete blob cannot be sealed.
	if c, _ := e.do("POST", "/v1/blobs/"+id1+"/complete", put, nil); c != 409 {
		t.Errorf("complete with missing chunk: %d", c)
	}
	var st Status
	_, raw := e.do("GET", "/v1/blobs/"+id1, put, nil)
	_ = json.Unmarshal(raw, &st)
	if len(st.Have) != 1 || st.Have[0] != 0 || st.Complete {
		t.Errorf("status %+v", st)
	}
}

func TestInitValidationAndQuota(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.MaxBlobSize = 100; c.MaxChunkSize = 60; c.MaxChunks = 3; c.MaxTotal = 120 })
	put := func(id string) string { return e.tok(id, ScopePut, "alice", time.Minute) }
	mk := func(sizes ...int) []byte {
		var chunks [][]byte
		for _, n := range sizes {
			chunks = append(chunks, bytes.Repeat([]byte{'x'}, n))
		}
		return initBody(decl(chunks...))
	}
	short := initBody([][]byte{make([]byte, 5)}, []int64{10})
	cases := []struct {
		name string
		id   string
		body []byte
		want int
	}{
		{"empty", id1, initBody(nil, nil), 400},
		{"mismatched lengths", id1, initBody([][]byte{make([]byte, 32)}, []int64{1, 2}), 400},
		{"short hash", id1, short, 400},
		{"zero size", id1, mk(0), 400},
		{"chunk too big", id1, mk(61), 400},
		{"too many chunks", id1, mk(1, 1, 1, 1), 400},
		{"blob too big", id1, mk(60, 41), 507},
		{"unknown field", id1, []byte(`{"chunk_hashes":[],"x":1}`), 400},
		{"not json", id1, []byte(`nope`), 400},
		{"ok", id1, mk(60, 40), 200},
		{"total quota", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", mk(30), 507},
	}
	for _, c := range cases {
		if got, _ := e.do("POST", "/v1/blobs/"+c.id, put(c.id), c.body); got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}
	// Different declaration for an existing id conflicts; same one is idempotent.
	if c, _ := e.do("POST", "/v1/blobs/"+id1, put(id1), mk(60, 39)); c != 409 {
		t.Errorf("conflicting re-init: %d", c)
	}
	if c, _ := e.do("POST", "/v1/blobs/"+id1, put(id1), mk(60, 40)); c != 200 {
		t.Errorf("idempotent re-init: %d", c)
	}
	// Deleting frees quota.
	if c, _ := e.do("DELETE", "/v1/blobs/"+id1, put(id1), nil); c != 200 {
		t.Fatalf("delete: %d", c)
	}
	if e.st.Used() != 0 {
		t.Errorf("used = %d after delete", e.st.Used())
	}
	if c, _ := e.do("POST", "/v1/blobs/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", put("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), mk(30)); c != 200 {
		t.Errorf("init after freeing quota: %d", c)
	}
}

func TestOversizedChunkRejected(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.MaxChunkSize = 16 })
	put := e.tok(id1, ScopePut, "alice", time.Minute)
	hs, ss := decl([]byte("0123456789"))
	e.do("POST", "/v1/blobs/"+id1, put, initBody(hs, ss))
	if c, _ := e.do("PUT", "/v1/blobs/"+id1+"/chunks/0", put, bytes.Repeat([]byte{'a'}, 1000)); c != 400 {
		t.Errorf("oversized chunk body: %d", c)
	}
	if c, _ := e.do("GET", "/v1/blobs/"+id1+"/chunks/0", e.tok(id1, ScopeGet, "bob", time.Minute), nil); c != 409 {
		t.Errorf("incomplete get: %d", c)
	}
}

func TestPersistenceAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig(dir)
	st, _ := Open(cfg)
	hs, ss := decl([]byte("abc"), []byte("def"))
	if _, err := st.Init(id1, "alice", hs, ss); err != nil {
		t.Fatal(err)
	}
	if err := st.PutChunk(id1, "alice", 1, strings.NewReader("def")); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if st2.Used() != 6 {
		t.Errorf("used after reopen = %d", st2.Used())
	}
	s, err := st2.Init(id1, "alice", hs, ss)
	if err != nil || len(s.Have) != 1 || s.Have[0] != 1 {
		t.Fatalf("resume state: %+v %v", s, err)
	}
	if err := st2.PutChunk(id1, "alice", 0, strings.NewReader("abc")); err != nil {
		t.Fatal(err)
	}
	if err := st2.Complete(id1, "alice"); err != nil {
		t.Fatal(err)
	}
	st3, _ := Open(cfg)
	if s, _ := st3.Status(id1); !s.Complete || len(s.Have) != 2 {
		t.Errorf("after reopen: %+v", s)
	}
	if bad, _ := st3.Verify(id1); len(bad) != 0 {
		t.Errorf("verify: %v", bad)
	}
	// Corrupt a stored chunk on disk; the scrub must find it.
	p := filepath.Join(dir, id1, "chunks", fmt.Sprintf("%08d", 1))
	if err := os.WriteFile(p, []byte("XXX"), 0o600); err != nil {
		t.Fatal(err)
	}
	if bad, _ := st3.Verify(id1); len(bad) != 1 || bad[0] != 1 {
		t.Errorf("scrub did not flag corruption: %v", bad)
	}
}

func TestStoreRejectsBadIDs(t *testing.T) {
	st, _ := Open(DefaultConfig(t.TempDir()))
	for _, id := range []string{"", "..", "../x", id1 + "0", strings.ToUpper(id1), "zz" + id1[2:]} {
		if _, err := st.Status(id); err != ErrBadID {
			t.Errorf("id %q: %v", id, err)
		}
	}
}
