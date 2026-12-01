package security

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestPassphraseKeystoreRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "keystore.json")
	bundle := &SecretBundle{
		UserSigningPrivate:   []byte("user-sign-priv-32bytes-012345678"),
		UserExchangePrivate:  []byte("user-exch-priv-32bytes-012345678"),
		DeviceSigningPrivate: []byte("dev-sign-priv-32bytes-0123456789"),
		DeviceExchangePriv:   []byte("dev-exch-priv-32bytes-0123456789"),
		LocalMasterKey:       make([]byte, 32),
	}
	if _, err := rand.Read(bundle.LocalMasterKey); err != nil {
		t.Fatal(err)
	}

	if err := SealWithPassphrase(p, bundle, "correct-horse-battery"); err != nil {
		t.Fatalf("seal: %v", err)
	}
	opened, err := OpenWithPassphrase(p, "correct-horse-battery")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !ConstantTimeEqual(opened.LocalMasterKey, bundle.LocalMasterKey) {
		t.Fatal("master key mismatch")
	}

	// Wrong passphrase must fail
	if _, err := OpenWithPassphrase(p, "wrong-passphrase-123"); err == nil {
		t.Fatal("expected error with wrong passphrase")
	}

	// Tampered file must fail
	b, _ := os.ReadFile(p)
	b[len(b)-5] ^= 0xff
	_ = os.WriteFile(p, b, 0600)
	if _, err := OpenWithPassphrase(p, "correct-horse-battery"); err == nil {
		t.Fatal("expected error on tampered keystore")
	}
}

func TestPlatformKeyWrapRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "keystore-os.json")
	wrapKey := make([]byte, 32)
	_, _ = rand.Read(wrapKey)

	bundle := &SecretBundle{LocalMasterKey: []byte("0123456789abcdef0123456789abcdef")}
	if err := SealWithPlatformKey(p, bundle, wrapKey); err != nil {
		t.Fatalf("seal platform: %v", err)
	}
	opened, err := OpenWithPlatformKey(p, wrapKey)
	if err != nil {
		t.Fatalf("open platform: %v", err)
	}
	if !ConstantTimeEqual(opened.LocalMasterKey, bundle.LocalMasterKey) {
		t.Fatal("master key mismatch")
	}
}
