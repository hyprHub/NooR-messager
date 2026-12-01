// Package updater implements signed binary update verification for NOOR (Phase 12).
//
// Update packages are described by a JSON manifest signed with the Hub update
// Ed25519 key. Clients never install a binary whose signature or checksum fails.
package updater

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const domain = "NOOR-UPDATE-v1\x00"

// Manifest describes one published update artifact.
type Manifest struct {
	Version   string `json:"version"`
	Platform  string `json:"platform"` // linux-amd64, windows-amd64
	SHA256    string `json:"sha256"`   // hex of binary
	URL       string `json:"url,omitempty"`
	Notes     string `json:"notes,omitempty"`
	Signature string `json:"signature"` // hex Ed25519 over domain||version||platform||sha256
}

// SignManifest is used by SHOOR release tooling (and tests).
func SignManifest(priv ed25519.PrivateKey, m *Manifest) error {
	if m.Version == "" || m.Platform == "" || m.SHA256 == "" {
		return errors.New("incomplete manifest")
	}
	if _, err := hex.DecodeString(m.SHA256); err != nil || len(m.SHA256) != 64 {
		return errors.New("sha256 must be 64 hex chars")
	}
	msg := []byte(domain + m.Version + "\x00" + m.Platform + "\x00" + strings.ToLower(m.SHA256))
	sig := ed25519.Sign(priv, msg)
	m.Signature = hex.EncodeToString(sig)
	return nil
}

// VerifyManifest checks the Ed25519 signature against the Hub update public key.
func VerifyManifest(pub ed25519.PublicKey, m Manifest) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid public key")
	}
	if m.Version == "" || m.Platform == "" || len(m.SHA256) != 64 {
		return errors.New("incomplete manifest")
	}
	sig, err := hex.DecodeString(m.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid signature encoding")
	}
	msg := []byte(domain + m.Version + "\x00" + m.Platform + "\x00" + strings.ToLower(m.SHA256))
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("signature verification failed")
	}
	return nil
}

// VerifyBinary checks that the file at path has the expected SHA-256.
func VerifyBinary(path, wantHex string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, wantHex) {
		return fmt.Errorf("checksum mismatch: got %s want %s", got, wantHex)
	}
	return nil
}

// InstallVerified copies src to dst only after manifest + checksum checks pass.
// It never overwrites dst in place without a temp file + rename.
func InstallVerified(pub ed25519.PublicKey, m Manifest, srcPath, dstPath string) error {
	if err := VerifyManifest(pub, m); err != nil {
		return err
	}
	if err := VerifyBinary(srcPath, m.SHA256); err != nil {
		return err
	}
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	tmp := dstPath + ".noor-new"
	if err := os.WriteFile(tmp, data, 0755); err != nil {
		return err
	}
	if err := VerifyBinary(tmp, m.SHA256); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dstPath)
}

// HistoryEntry is a recorded deploy/rollback event (in-memory or DB-backed).
type HistoryEntry struct {
	Version  string    `json:"version"`
	Platform string    `json:"platform"`
	Action   string    `json:"action"` // deploy | rollback | check
	At       time.Time `json:"at"`
	OK       bool      `json:"ok"`
	Detail   string    `json:"detail,omitempty"`
}

// MarshalManifest pretty-prints a manifest for .update files.
func MarshalManifest(m Manifest) ([]byte, error) {
	return json.MarshalIndent(m, "", "  ")
}

// ParseManifest loads a manifest from JSON bytes.
func ParseManifest(b []byte) (Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return m, err
	}
	return m, nil
}
