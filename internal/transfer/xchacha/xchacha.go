// Package xchacha supplies the production AEAD (XChaCha20-Poly1305) for the
// transfer package. It is a separate package so that transfer itself stays
// standard-library only.
package xchacha

import (
	"crypto/cipher"

	"golang.org/x/crypto/chacha20poly1305"
)

// Factory builds an XChaCha20-Poly1305 AEAD (24-byte nonce) from a 32-byte key.
func Factory(key []byte) (cipher.AEAD, error) {
	return chacha20poly1305.NewX(key)
}
