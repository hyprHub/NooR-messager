package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestSignVerifyInstall(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "noor")
	payload := []byte("fake-binary-content-v1.2.3")
	if err := os.WriteFile(bin, payload, 0755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	m := Manifest{
		Version:  "1.2.3",
		Platform: "linux-amd64",
		SHA256:   hex.EncodeToString(sum[:]),
		Notes:    "test",
	}
	if err := SignManifest(priv, &m); err != nil {
		t.Fatal(err)
	}
	if err := VerifyManifest(pub, m); err != nil {
		t.Fatal(err)
	}
	// Tamper
	bad := m
	bad.Version = "9.9.9"
	if err := VerifyManifest(pub, bad); err == nil {
		t.Fatal("tampered version must fail")
	}
	dst := filepath.Join(dir, "installed")
	if err := InstallVerified(pub, m, bin, dst); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dst)
	if string(got) != string(payload) {
		t.Fatal("installed content differs")
	}
	// Wrong checksum
	m2 := m
	m2.SHA256 = hex.EncodeToString(make([]byte, 32))
	_ = SignManifest(priv, &m2)
	if err := InstallVerified(pub, m2, bin, filepath.Join(dir, "x")); err == nil {
		t.Fatal("checksum mismatch must fail")
	}
}
