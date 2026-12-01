// Package transfertest provides stdlib-only AEADs so that package transfer can
// be tested without third-party modules. Never use it in production: the real
// factory is transfer/xchacha.
package transfertest

import (
	"crypto/aes"
	"crypto/cipher"
)

// GCM is AES-256-GCM with a 12-byte nonce.
func GCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

type wide struct{ cipher.AEAD }

func (wide) NonceSize() int { return 24 }

func (w wide) Seal(dst, nonce, pt, ad []byte) []byte {
	return w.AEAD.Seal(dst, nonce[12:], pt, ad)
}

func (w wide) Open(dst, nonce, ct, ad []byte) ([]byte, error) {
	return w.AEAD.Open(dst, nonce[12:], ct, ad)
}

// Wide24 mimics XChaCha20-Poly1305's 24-byte nonce so tests exercise the same
// nonce-prefix geometry as production. Test only: it reuses GCM internally.
func Wide24(key []byte) (cipher.AEAD, error) {
	g, err := GCM(key)
	if err != nil {
		return nil, err
	}
	return wide{g}, nil
}
