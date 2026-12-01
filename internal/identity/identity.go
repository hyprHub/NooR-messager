package identity

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

type Identity struct {
	SigningPrivate  ed25519.PrivateKey
	SigningPublic   ed25519.PublicKey
	ExchangePrivate *ecdh.PrivateKey
	ExchangePublic  *ecdh.PublicKey
}

func Generate() (*Identity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate signing key: %w", err)
	}
	xpriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate exchange key: %w", err)
	}
	return &Identity{SigningPrivate: priv, SigningPublic: pub, ExchangePrivate: xpriv, ExchangePublic: xpriv.PublicKey()}, nil
}
func (i *Identity) Fingerprint() string {
	sum := sha256.Sum256(i.SigningPublic)
	return hex.EncodeToString(sum[:])
}
