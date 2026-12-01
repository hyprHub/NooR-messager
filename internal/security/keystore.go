package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/argon2"

	cryptobox "noor/internal/crypto"
)

const (
	argonMemory      = 64 * 1024
	argonIterations  = 3
	argonParallelism = 2
	argonKeyLen      = 32
	saltLen          = 16
)

var ErrKeystoreLocked = errors.New("keystore is locked or passphrase required")

// EncryptedVaultFile stores sensitive key material wrapped with Argon2id + XChaCha20-Poly1305.
type EncryptedVaultFile struct {
	Version    int    `json:"version"`
	Protected  bool   `json:"protected"` // true = Argon2id passphrase, false = OS keystore or local key
	Salt       []byte `json:"salt,omitempty"`
	Memory     uint32 `json:"memory,omitempty"`
	Iterations uint32 `json:"iterations,omitempty"`
	Parallel   uint8  `json:"parallel,omitempty"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// SecretBundle holds the private keys protected by the keystore.
type SecretBundle struct {
	UserSigningPrivate   []byte `json:"user_signing_private"`
	UserExchangePrivate  []byte `json:"user_exchange_private"`
	DeviceSigningPrivate []byte `json:"device_signing_private"`
	DeviceExchangePriv   []byte `json:"device_exchange_private"`
	LocalMasterKey       []byte `json:"local_master_key"`
}

// Wipe zeroes all sensitive byte slices in SecretBundle.
func (b *SecretBundle) Wipe() {
	if b == nil {
		return
	}
	wipeBytes(b.UserSigningPrivate)
	wipeBytes(b.UserExchangePrivate)
	wipeBytes(b.DeviceSigningPrivate)
	wipeBytes(b.DeviceExchangePriv)
	wipeBytes(b.LocalMasterKey)
}

func wipeBytes(s []byte) {
	for i := range s {
		s[i] = 0
	}
}

// SealWithPassphrase encrypts a SecretBundle using Argon2id + XChaCha20-Poly1305.
func SealWithPassphrase(path string, bundle *SecretBundle, passphrase string) error {
	if len(passphrase) < 8 {
		return errors.New("passphrase must be at least 8 characters")
	}
	plain, err := json.Marshal(bundle)
	if err != nil {
		return err
	}
	defer wipeBytes(plain)

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	key := argon2.IDKey([]byte(passphrase), salt, argonIterations, argonMemory, argonParallelism, argonKeyLen)
	defer wipeBytes(key)

	nonce, ct, err := cryptobox.Encrypt(key, plain, []byte("noor-keystore-v1"))
	if err != nil {
		return err
	}
	vf := EncryptedVaultFile{
		Version:    1,
		Protected:  true,
		Salt:       salt,
		Memory:     argonMemory,
		Iterations: argonIterations,
		Parallel:   argonParallelism,
		Nonce:      nonce,
		Ciphertext: ct,
	}
	return writeVaultFile(path, vf)
}

// OpenWithPassphrase decrypts a passphrase-protected SecretBundle.
func OpenWithPassphrase(path, passphrase string) (*SecretBundle, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var vf EncryptedVaultFile
	if err := json.Unmarshal(b, &vf); err != nil {
		return nil, fmt.Errorf("parse keystore: %w", err)
	}
	if !vf.Protected {
		return nil, errors.New("keystore is not passphrase-protected")
	}
	if vf.Memory < 8*1024 || vf.Memory > 512*1024 || vf.Iterations < 1 || vf.Iterations > 20 || vf.Parallel < 1 || vf.Parallel > 16 {
		return nil, errors.New("invalid argon2 parameters")
	}
	key := argon2.IDKey([]byte(passphrase), vf.Salt, vf.Iterations, vf.Memory, vf.Parallel, argonKeyLen)
	defer wipeBytes(key)

	plain, err := cryptobox.Decrypt(key, vf.Nonce, vf.Ciphertext, []byte("noor-keystore-v1"))
	if err != nil {
		return nil, errors.New("invalid passphrase or corrupted keystore")
	}
	defer wipeBytes(plain)

	var bundle SecretBundle
	if err := json.Unmarshal(plain, &bundle); err != nil {
		return nil, fmt.Errorf("decode secret bundle: %w", err)
	}
	return &bundle, nil
}

// SealWithPlatformKey encrypts a SecretBundle with an OS-protected 32-byte key.
func SealWithPlatformKey(path string, bundle *SecretBundle, wrapKey []byte) error {
	if len(wrapKey) != 32 {
		return errors.New("wrap key must be 32 bytes")
	}
	plain, err := json.Marshal(bundle)
	if err != nil {
		return err
	}
	defer wipeBytes(plain)

	nonce, ct, err := cryptobox.Encrypt(wrapKey, plain, []byte("noor-keystore-os-v1"))
	if err != nil {
		return err
	}
	vf := EncryptedVaultFile{
		Version:    1,
		Protected:  false,
		Nonce:      nonce,
		Ciphertext: ct,
	}
	return writeVaultFile(path, vf)
}

// OpenWithPlatformKey decrypts a platform-wrapped SecretBundle.
func OpenWithPlatformKey(path string, wrapKey []byte) (*SecretBundle, error) {
	if len(wrapKey) != 32 {
		return nil, errors.New("wrap key must be 32 bytes")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var vf EncryptedVaultFile
	if err := json.Unmarshal(b, &vf); err != nil {
		return nil, fmt.Errorf("parse keystore: %w", err)
	}
	if vf.Protected {
		return nil, ErrKeystoreLocked
	}
	plain, err := cryptobox.Decrypt(wrapKey, vf.Nonce, vf.Ciphertext, []byte("noor-keystore-os-v1"))
	if err != nil {
		return nil, errors.New("failed to decrypt keystore with platform key")
	}
	defer wipeBytes(plain)

	var bundle SecretBundle
	if err := json.Unmarshal(plain, &bundle); err != nil {
		return nil, fmt.Errorf("decode secret bundle: %w", err)
	}
	return &bundle, nil
}

func writeVaultFile(path string, vf EncryptedVaultFile) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(vf, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ConstantTimeEqual compares two byte slices in constant time.
func ConstantTimeEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
