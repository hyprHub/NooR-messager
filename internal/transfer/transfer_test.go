package transfer

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"noor/internal/transfer/transfertest"
)

func randBytes(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

var factories = map[string]AEADFactory{"gcm12": transfertest.GCM, "wide24": transfertest.Wide24}

func TestPrepareAndChunkRoundTrip(t *testing.T) {
	cs := MinChunkSize
	sizes := []int{0, 1, cs - 1, cs, cs + 1, 3*cs + 17}
	for fname, f := range factories {
		for _, size := range sizes {
			data := randBytes(t, size)
			a, err := Prepare(f, "a.bin", bytes.NewReader(data), int64(size), cs)
			if err != nil {
				t.Fatalf("%s/%d: %v", fname, size, err)
			}
			cc, err := newChunkCipher(f, a.Key, &a.Manifest)
			if err != nil {
				t.Fatal(err)
			}
			var out []byte
			for i := range a.Manifest.ChunkHashes {
				lo := i * cs
				hi := min(lo+cs, size)
				ct := cc.seal(i, data[lo:hi])
				if int64(len(ct)) != cc.cipherLen(i) {
					t.Fatalf("%s/%d chunk %d: cipherLen mismatch", fname, size, i)
				}
				pt, err := cc.open(i, ct)
				if err != nil {
					t.Fatalf("%s/%d chunk %d: %v", fname, size, i, err)
				}
				out = append(out, pt...)
			}
			if !bytes.Equal(out, data) {
				t.Fatalf("%s/%d: plaintext mismatch", fname, size)
			}
			if got := ChunkCount(int64(size), cs); got != len(a.Manifest.ChunkHashes) {
				t.Fatalf("chunk count %d != %d", got, len(a.Manifest.ChunkHashes))
			}
		}
	}
}

func TestSealIsDeterministicPerFile(t *testing.T) {
	data := randBytes(t, 2*MinChunkSize)
	a, _ := Prepare(transfertest.Wide24, "x", bytes.NewReader(data), int64(len(data)), MinChunkSize)
	cc, _ := newChunkCipher(transfertest.Wide24, a.Key, &a.Manifest)
	if !bytes.Equal(cc.seal(1, data[MinChunkSize:]), cc.seal(1, data[MinChunkSize:])) {
		t.Fatal("sealing must be deterministic so resumed uploads match manifest hashes")
	}
	b, _ := Prepare(transfertest.Wide24, "x", bytes.NewReader(data), int64(len(data)), MinChunkSize)
	if bytes.Equal(a.Key, b.Key) || bytes.Equal(a.Manifest.NoncePrefix, b.Manifest.NoncePrefix) || a.Manifest.FileID == b.Manifest.FileID {
		t.Fatal("key, nonce prefix and file id must be fresh per Prepare")
	}
	if bytes.Equal(a.Manifest.ChunkHashes[0], b.Manifest.ChunkHashes[0]) {
		t.Fatal("same plaintext under different keys must give different ciphertext")
	}
}

func TestTamperingIsDetected(t *testing.T) {
	cs := MinChunkSize
	data := randBytes(t, 3*cs)
	f := transfertest.Wide24
	a, _ := Prepare(f, "x", bytes.NewReader(data), int64(len(data)), cs)
	cc, _ := newChunkCipher(f, a.Key, &a.Manifest)
	ct0, ct1 := cc.seal(0, data[:cs]), cc.seal(1, data[cs:2*cs])

	flipped := append([]byte(nil), ct0...)
	flipped[5] ^= 1
	if _, err := cc.open(0, flipped); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("bit flip: %v", err)
	}
	if _, err := cc.open(0, ct1); !errors.Is(err, ErrIntegrity) {
		t.Fatal("chunk reordering must fail")
	}
	if _, err := cc.open(1, ct0); !errors.Is(err, ErrIntegrity) {
		t.Fatal("chunk reordering must fail")
	}
	if _, err := cc.open(0, ct0[:len(ct0)-1]); !errors.Is(err, ErrIntegrity) {
		t.Fatal("truncated chunk must fail")
	}
	wrong := append([]byte(nil), a.Key...)
	wrong[0] ^= 1
	cw, _ := newChunkCipher(f, wrong, &a.Manifest)
	if _, err := cw.open(0, ct0); !errors.Is(err, ErrIntegrity) {
		t.Fatal("wrong key must fail")
	}
	// Changing manifest geometry changes the AAD, so a forged manifest cannot
	// make valid ciphertext decrypt into something else.
	for name, mut := range map[string]func(m *Manifest){
		"size":    func(m *Manifest) { m.Size-- },
		"chunk":   func(m *Manifest) { m.ChunkSize *= 2 },
		"file id": func(m *Manifest) { m.FileID = strings.Repeat("a", 32) },
	} {
		m := a.Manifest
		mut(&m)
		cm, err := newChunkCipher(f, a.Key, &m)
		if err != nil {
			continue
		}
		if _, err := cm.open(0, ct0); err == nil {
			t.Fatalf("manifest mutation %q not detected", name)
		}
	}
}

func TestPrepareRejectsShortSource(t *testing.T) {
	_, err := Prepare(transfertest.GCM, "x", bytes.NewReader(make([]byte, 10)), 100, MinChunkSize)
	if err == nil {
		t.Fatal("expected error when the source is shorter than declared")
	}
}

func TestPrepareRejectsBadGeometry(t *testing.T) {
	if _, err := Prepare(transfertest.GCM, "x", bytes.NewReader(nil), 0, 10); err == nil {
		t.Fatal("chunk size below minimum must be rejected")
	}
	if _, err := Prepare(transfertest.GCM, "x", bytes.NewReader(nil), -1, MinChunkSize); err == nil {
		t.Fatal("negative size must be rejected")
	}
}

func TestManifestValidate(t *testing.T) {
	data := randBytes(t, MinChunkSize+1)
	good, _ := Prepare(transfertest.GCM, "doc.pdf", bytes.NewReader(data), int64(len(data)), MinChunkSize)
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(a *Attachment){
		"version":     func(a *Attachment) { a.Manifest.Version = 2 },
		"file id":     func(a *Attachment) { a.Manifest.FileID = "../../etc/passwd" },
		"upper id":    func(a *Attachment) { a.Manifest.FileID = strings.ToUpper(a.Manifest.FileID) },
		"size":        func(a *Attachment) { a.Manifest.Size = MaxFileSize + 1 },
		"chunk low":   func(a *Attachment) { a.Manifest.ChunkSize = 1 },
		"chunk high":  func(a *Attachment) { a.Manifest.ChunkSize = MaxChunkSize + 1 },
		"name empty":  func(a *Attachment) { a.Manifest.Name = "" },
		"name long":   func(a *Attachment) { a.Manifest.Name = strings.Repeat("a", 256) },
		"name utf8":   func(a *Attachment) { a.Manifest.Name = "\xff\xfe" },
		"plain hash":  func(a *Attachment) { a.Manifest.PlainSHA256 = []byte{1} },
		"hash count":  func(a *Attachment) { a.Manifest.ChunkHashes = a.Manifest.ChunkHashes[:1] },
		"chunk hash":  func(a *Attachment) { a.Manifest.ChunkHashes[0] = []byte{1} },
		"key length":  func(a *Attachment) { a.Key = a.Key[:16] },
		"nonce short": func(a *Attachment) { a.Manifest.NoncePrefix = a.Manifest.NoncePrefix[:1] },
	}
	for name, mut := range cases {
		raw, _ := json.Marshal(good)
		var a Attachment
		_ = json.Unmarshal(raw, &a)
		mut(&a)
		err := a.Validate()
		if err == nil {
			_, err = newChunkCipher(transfertest.GCM, a.Key, &a.Manifest)
		}
		if err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestSanitizeName(t *testing.T) {
	long := strings.Repeat("é", 200) // 400 bytes
	cases := []struct{ in, want string }{
		{"report.pdf", "report.pdf"},
		{"../../etc/passwd", "passwd"},
		{`C:\Windows\system32\evil.exe`, "evil.exe"},
		{"a/b/c.txt", "c.txt"},
		{"", "file"},
		{"..", "file"},
		{"  ...  ", "file"},
		{"na\x00me\n.txt", "name.txt"},
		{`a<b>c:d"e|f?g*h`, "a_b_c_d_e_f_g_h"},
		{"CON", "_CON"},
		{"nul.txt", "_nul.txt"},
		{"trailing. ", "trailing"},
	}
	for _, c := range cases {
		if got := SanitizeName(c.in); got != c.want {
			t.Errorf("SanitizeName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	got := SanitizeName(long)
	if len(got) > MaxNameLen || strings.ContainsRune(got, '\ufffd') {
		t.Errorf("long name not truncated on a rune boundary: len=%d", len(got))
	}
}

func TestCheckBase(t *testing.T) {
	ok := []string{"https://storage.example.com", "http://127.0.0.1:8444", "http://localhost:1", "http://[::1]:9"}
	bad := []string{"http://storage.example.com", "ftp://x", "https://user:pw@x.com", "", "://", "http://10.0.0.5"}
	for _, u := range ok {
		if err := checkBase(u); err != nil {
			t.Errorf("%q should be allowed: %v", u, err)
		}
	}
	for _, u := range bad {
		if err := checkBase(u); err == nil {
			t.Errorf("%q should be refused", u)
		}
	}
}

func FuzzManifestValidate(f *testing.F) {
	data := make([]byte, MinChunkSize)
	a, _ := Prepare(transfertest.GCM, "x", bytes.NewReader(data), int64(len(data)), MinChunkSize)
	seed, _ := json.Marshal(a)
	f.Add(seed)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"manifest":{"v":1,"size":-5,"chunk_size":70000}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var at Attachment
		if json.Unmarshal(raw, &at) != nil {
			return
		}
		if at.Validate() == nil {
			// A valid manifest must always be usable without panicking.
			if cc, err := newChunkCipher(transfertest.GCM, at.Key, &at.Manifest); err == nil {
				_, _ = cc.open(0, []byte("garbage"))
			}
		}
	})
}

func FuzzOpenChunk(f *testing.F) {
	data := randBytes(f, MinChunkSize)
	a, _ := Prepare(transfertest.Wide24, "x", bytes.NewReader(data), int64(len(data)), MinChunkSize)
	cc, _ := newChunkCipher(transfertest.Wide24, a.Key, &a.Manifest)
	f.Add(cc.seal(0, data), 0)
	f.Add([]byte{}, 3)
	f.Fuzz(func(t *testing.T, ct []byte, idx int) {
		pt, err := cc.open(idx, ct)
		if err == nil && idx == 0 && !bytes.Equal(pt, data) {
			t.Fatal("accepted a ciphertext that decrypts to different plaintext")
		}
	})
}
