// Package tests holds cross-package integration tests.
package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"noor/internal/storage"
	"noor/internal/transfer"
	"noor/internal/transfer/transfertest"
)

var aead = transfertest.Wide24 // 24-byte nonce, like XChaCha20-Poly1305

const cs = transfer.MinChunkSize

type node struct {
	t    *testing.T
	dir  string
	priv ed25519.PrivateKey
	ts   *httptest.Server
	// failAfter > 0: after that many matching requests, answer 500.
	mu        sync.Mutex
	failPut   int
	failGet   int
	puts      atomic.Int64
	gets      atomic.Int64
	storeRoot string
}

func newNode(t *testing.T) *node {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	root := t.TempDir()
	st, err := storage.Open(storage.DefaultConfig(root))
	if err != nil {
		t.Fatal(err)
	}
	h := storage.NewServer(st, pub, nil, 16).Handler()
	n := &node{t: t, priv: priv, storeRoot: root}
	n.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isChunk := strings.Contains(r.URL.Path, "/chunks/")
		if isChunk && r.Method == "PUT" {
			c := n.puts.Add(1)
			n.mu.Lock()
			lim := n.failPut
			n.mu.Unlock()
			if lim > 0 && c > int64(lim) {
				http.Error(w, "injected", 500)
				return
			}
		}
		if isChunk && r.Method == "GET" {
			c := n.gets.Add(1)
			n.mu.Lock()
			lim := n.failGet
			n.mu.Unlock()
			if lim > 0 && c > int64(lim) {
				http.Error(w, "injected", 500)
				return
			}
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(n.ts.Close)
	return n
}

func (n *node) target(id, scope, sub string) transfer.Target {
	tok := storage.SignToken(n.priv, storage.Claims{FileID: id, Scope: scope, Subject: sub, Expires: time.Now().Add(time.Hour).Unix()})
	return transfer.Target{BaseURL: n.ts.URL, Token: tok}
}

func (n *node) setFail(put, get int) {
	n.mu.Lock()
	n.failPut, n.failGet = put, get
	n.mu.Unlock()
	n.puts.Store(0)
	n.gets.Store(0)
}

var fast = transfer.Options{Parallel: 3, Retries: -1, Backoff: time.Millisecond}

func data(t testing.TB, n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func TestRoundTripVariousSizes(t *testing.T) {
	n := newNode(t)
	for _, size := range []int{0, 1, cs - 1, cs, cs + 1, 5*cs + 123} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			plain := data(t, size)
			a, err := transfer.Prepare(aead, "../weird/name?.bin", bytes.NewReader(plain), int64(size), cs)
			if err != nil {
				t.Fatal(err)
			}
			id := a.Manifest.FileID
			if err := transfer.Upload(context.Background(), aead, n.target(id, storage.ScopePut, "NOOR-000001"), a, bytes.NewReader(plain), fast); err != nil {
				t.Fatal(err)
			}
			dst := filepath.Join(t.TempDir(), transfer.SanitizeName(a.Manifest.Name))
			if err := transfer.Download(context.Background(), aead, n.target(id, storage.ScopeGet, "NOOR-000002"), a, dst, fast); err != nil {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(dst)
			if !bytes.Equal(got, plain) {
				t.Fatal("downloaded file differs from original")
			}
			for _, suffix := range []string{".noor-part", ".noor-state"} {
				if _, err := os.Stat(dst + suffix); err == nil {
					t.Errorf("leftover %s", suffix)
				}
			}
			if fi, _ := os.Stat(dst); fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
				t.Errorf("file mode too open: %v", fi.Mode())
			}
		})
	}
}

func TestStorageNeverSeesPlaintext(t *testing.T) {
	n := newNode(t)
	marker := bytes.Repeat([]byte("TOP-SECRET-PLAINTEXT-"), 10000)
	a, _ := transfer.Prepare(aead, "s.txt", bytes.NewReader(marker), int64(len(marker)), cs)
	if err := transfer.Upload(context.Background(), aead, n.target(a.Manifest.FileID, storage.ScopePut, "u"), a, bytes.NewReader(marker), fast); err != nil {
		t.Fatal(err)
	}
	err := filepath.Walk(n.storeRoot, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return err
		}
		b, _ := os.ReadFile(p)
		if bytes.Contains(b, []byte("TOP-SECRET")) || bytes.Contains(b, a.Key) {
			t.Errorf("plaintext or key found in storage file %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestUploadResumesAfterFailure(t *testing.T) {
	n := newNode(t)
	plain := data(t, 10*cs)
	a, _ := transfer.Prepare(aead, "big.bin", bytes.NewReader(plain), int64(len(plain)), cs)
	id := a.Manifest.FileID
	up := n.target(id, storage.ScopePut, "alice")

	n.setFail(4, 0) // the node dies after 4 chunks
	if err := transfer.Upload(context.Background(), aead, up, a, bytes.NewReader(plain), fast); err == nil {
		t.Fatal("expected failure")
	}
	if got := n.puts.Load(); got < 4 {
		t.Fatalf("only %d PUTs happened", got)
	}
	// Download must be impossible before completion.
	dst := filepath.Join(t.TempDir(), "x")
	if err := transfer.Download(context.Background(), aead, n.target(id, storage.ScopeGet, "bob"), a, dst, fast); err == nil {
		t.Fatal("download of an incomplete blob must fail")
	}
	// Node is healthy again: only the missing chunks may be sent.
	n.setFail(0, 0)
	if err := transfer.Upload(context.Background(), aead, up, a, bytes.NewReader(plain), fast); err != nil {
		t.Fatal(err)
	}
	// Parallel uploads can overshoot the fail limit by a few in-flight PUTs.
	if got := n.puts.Load(); got > 10 || got < 1 {
		t.Fatalf("resume sent %d chunks; expected roughly the missing ones", got)
	}
	if err := transfer.Download(context.Background(), aead, n.target(id, storage.ScopeGet, "bob"), a, dst, fast); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, plain) {
		t.Fatal("content differs after resumed upload")
	}
	// Uploading again after completion is a cheap no-op.
	n.setFail(0, 0)
	if err := transfer.Upload(context.Background(), aead, up, a, bytes.NewReader(plain), fast); err != nil {
		t.Fatal(err)
	}
	if n.puts.Load() != 0 {
		t.Fatal("re-upload of a complete blob must not send chunks")
	}
}

func TestDownloadResumesAfterFailure(t *testing.T) {
	n := newNode(t)
	plain := data(t, 12*cs+5)
	a, _ := transfer.Prepare(aead, "big.bin", bytes.NewReader(plain), int64(len(plain)), cs)
	id := a.Manifest.FileID
	if err := transfer.Upload(context.Background(), aead, n.target(id, storage.ScopePut, "alice"), a, bytes.NewReader(plain), fast); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "out.bin")
	get := n.target(id, storage.ScopeGet, "bob")

	n.setFail(0, 5)
	var lastProgress transfer.Progress
	opt := fast
	opt.OnProgress = func(p transfer.Progress) { lastProgress = p }
	if err := transfer.Download(context.Background(), aead, get, a, dst, opt); err == nil {
		t.Fatal("expected failure")
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("destination must not exist after a failed download")
	}
	if _, err := os.Stat(dst + ".noor-state"); err != nil {
		t.Fatalf("state file missing: %v", err)
	}
	done := lastProgress.Chunks

	n.setFail(0, 0)
	if err := transfer.Download(context.Background(), aead, get, a, dst, opt); err != nil {
		t.Fatal(err)
	}
	total := len(a.Manifest.ChunkHashes)
	if got := int(n.gets.Load()); got > total-3 { // at least a few chunks were already on disk
		t.Fatalf("resume fetched %d chunks of %d (previously progressed %d)", got, total, done)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, plain) {
		t.Fatal("content differs after resumed download")
	}
	if lastProgress.Chunks != total || lastProgress.Bytes != int64(len(plain)) {
		t.Fatalf("final progress %+v", lastProgress)
	}
	// Existing destination is never overwritten.
	if err := transfer.Download(context.Background(), aead, get, a, dst, opt); !errors.Is(err, transfer.ErrExists) {
		t.Fatalf("want ErrExists, got %v", err)
	}
}

func TestDownloadCancelThenResume(t *testing.T) {
	n := newNode(t)
	plain := data(t, 20*cs)
	a, _ := transfer.Prepare(aead, "c.bin", bytes.NewReader(plain), int64(len(plain)), cs)
	id := a.Manifest.FileID
	_ = transfer.Upload(context.Background(), aead, n.target(id, storage.ScopePut, "alice"), a, bytes.NewReader(plain), fast)
	dst := filepath.Join(t.TempDir(), "c.bin")
	get := n.target(id, storage.ScopeGet, "bob")

	ctx, cancel := context.WithCancel(context.Background())
	opt := fast
	opt.Parallel = 1
	opt.OnProgress = func(p transfer.Progress) {
		if p.Chunks >= 6 {
			cancel()
		}
	}
	if err := transfer.Download(ctx, aead, get, a, dst, opt); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	n.setFail(0, 0)
	if err := transfer.Download(context.Background(), aead, get, a, dst, fast); err != nil {
		t.Fatal(err)
	}
	if got := n.gets.Load(); got > 14 {
		t.Fatalf("resume refetched %d chunks; at most 14 were missing", got)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, plain) {
		t.Fatal("content differs")
	}
}

func TestCorruptedStorageIsDetected(t *testing.T) {
	n := newNode(t)
	plain := data(t, 3*cs)
	a, _ := transfer.Prepare(aead, "x.bin", bytes.NewReader(plain), int64(len(plain)), cs)
	id := a.Manifest.FileID
	_ = transfer.Upload(context.Background(), aead, n.target(id, storage.ScopePut, "alice"), a, bytes.NewReader(plain), fast)

	// A faulty or malicious node flips a byte in a stored chunk.
	p := filepath.Join(n.storeRoot, id, "chunks", "00000001")
	raw, _ := os.ReadFile(p)
	raw[10] ^= 0xff
	_ = os.WriteFile(p, raw, 0o600)

	dst := filepath.Join(t.TempDir(), "x.bin")
	err := transfer.Download(context.Background(), aead, n.target(id, storage.ScopeGet, "bob"), a, dst, fast)
	if !errors.Is(err, transfer.ErrIntegrity) {
		t.Fatalf("want ErrIntegrity, got %v", err)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("corrupt file must not be exposed")
	}
}

func TestWrongKeyAndWrongManifest(t *testing.T) {
	n := newNode(t)
	plain := data(t, 2*cs)
	a, _ := transfer.Prepare(aead, "x.bin", bytes.NewReader(plain), int64(len(plain)), cs)
	id := a.Manifest.FileID
	_ = transfer.Upload(context.Background(), aead, n.target(id, storage.ScopePut, "alice"), a, bytes.NewReader(plain), fast)
	get := n.target(id, storage.ScopeGet, "bob")

	bad := *a
	bad.Key = append([]byte(nil), a.Key...)
	bad.Key[0] ^= 1
	if err := transfer.Download(context.Background(), aead, get, &bad, filepath.Join(t.TempDir(), "k"), fast); !errors.Is(err, transfer.ErrIntegrity) {
		t.Fatalf("wrong key: %v", err)
	}
	// Manifest claiming a different plaintext hash: all chunks verify but the
	// whole-file check refuses to publish the file.
	bad2 := *a
	bad2.Manifest.PlainSHA256 = bytes.Repeat([]byte{7}, 32)
	dst := filepath.Join(t.TempDir(), "h")
	if err := transfer.Download(context.Background(), aead, get, &bad2, dst, fast); !errors.Is(err, transfer.ErrIntegrity) {
		t.Fatalf("wrong plaintext hash: %v", err)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("file must not exist")
	}
	if _, err := os.Stat(dst + ".noor-part"); err == nil {
		t.Fatal("partial file must be removed after whole-file mismatch")
	}
}

func TestSourceChangedAfterPrepare(t *testing.T) {
	n := newNode(t)
	plain := data(t, 2*cs)
	a, _ := transfer.Prepare(aead, "x.bin", bytes.NewReader(plain), int64(len(plain)), cs)
	changed := append([]byte(nil), plain...)
	changed[cs+3] ^= 1
	err := transfer.Upload(context.Background(), aead, n.target(a.Manifest.FileID, storage.ScopePut, "alice"), a, bytes.NewReader(changed), fast)
	if !errors.Is(err, transfer.ErrSourceChanged) {
		t.Fatalf("want ErrSourceChanged, got %v", err)
	}
}

func TestRefusesInsecureStorageURL(t *testing.T) {
	plain := data(t, 10)
	a, _ := transfer.Prepare(aead, "x", bytes.NewReader(plain), 10, cs)
	tg := transfer.Target{BaseURL: "http://storage.example.com", Token: "t"}
	if err := transfer.Upload(context.Background(), aead, tg, a, bytes.NewReader(plain), fast); err == nil {
		t.Fatal("plain http to a remote host must be refused")
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var hit atomic.Bool
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit.Store(true) }))
	defer evil.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	plain := data(t, 10)
	a, _ := transfer.Prepare(aead, "x", bytes.NewReader(plain), 10, cs)
	err := transfer.Upload(context.Background(), aead, transfer.Target{BaseURL: redir.URL, Token: "secret"}, a, bytes.NewReader(plain), fast)
	if err == nil || hit.Load() {
		t.Fatalf("redirect followed (hit=%v err=%v)", hit.Load(), err)
	}
}

// Stress: many concurrent uploads and downloads against one node.
func TestConcurrentStress(t *testing.T) {
	n := newNode(t)
	const files = 12
	var wg sync.WaitGroup
	errs := make(chan error, files)
	for i := 0; i < files; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			plain := make([]byte, (i%4+1)*cs+i*977)
			_, _ = rand.Read(plain)
			a, err := transfer.Prepare(aead, fmt.Sprintf("f%d.bin", i), bytes.NewReader(plain), int64(len(plain)), cs)
			if err != nil {
				errs <- err
				return
			}
			id := a.Manifest.FileID
			opt := transfer.Options{Parallel: 4, Backoff: time.Millisecond}
			if err := transfer.Upload(context.Background(), aead, n.target(id, storage.ScopePut, fmt.Sprint("u", i)), a, bytes.NewReader(plain), opt); err != nil {
				errs <- err
				return
			}
			dst := filepath.Join(t.TempDir(), "out")
			if err := transfer.Download(context.Background(), aead, n.target(id, storage.ScopeGet, "r"), a, dst, opt); err != nil {
				errs <- err
				return
			}
			if got, _ := os.ReadFile(dst); !bytes.Equal(got, plain) {
				errs <- fmt.Errorf("file %d differs", i)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestLargeFile(t *testing.T) {
	if testing.Short() {
		t.Skip("large file")
	}
	n := newNode(t)
	plain := data(t, 24<<20+12345)
	a, err := transfer.Prepare(aead, "large.bin", bytes.NewReader(plain), int64(len(plain)), 0) // default 1 MiB chunks
	if err != nil {
		t.Fatal(err)
	}
	id := a.Manifest.FileID
	opt := transfer.Options{Parallel: 4}
	if err := transfer.Upload(context.Background(), aead, n.target(id, storage.ScopePut, "a"), a, bytes.NewReader(plain), opt); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "large.bin")
	if err := transfer.Download(context.Background(), aead, n.target(id, storage.ScopeGet, "b"), a, dst, opt); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, plain) {
		t.Fatal("large file differs")
	}
}
