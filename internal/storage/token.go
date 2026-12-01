// Package storage is the NOOR Storage node: a service that keeps encrypted
// file chunks. It never sees file keys or plaintext, verifies every chunk
// against a hash declared up front, and accepts only requests carrying a
// short-lived capability token signed by the Hub. Storage therefore holds no
// user database and no secret that could mint tokens: it knows only the Hub's
// Ed25519 public key.
package storage

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Token scopes.
const (
	ScopePut = "put" // init, upload chunks, complete, delete, status
	ScopeGet = "get" // status, download chunks
)

const tokenDomain = "NOOR-STORAGE-TOKEN-v1\x00"

// ErrToken is returned for every token failure; the reason is deliberately
// not exposed to callers of the HTTP API.
var ErrToken = errors.New("storage: invalid token")

// Claims is the signed payload of a capability token. A token is valid for
// exactly one file and one scope.
type Claims struct {
	FileID  string `json:"fid"`
	Scope   string `json:"sc"`
	Subject string `json:"sub"` // NOOR ID of the holder; owns the blob on init
	Expires int64  `json:"exp"` // unix seconds
}

// SignToken is used by the Hub (and tests). priv never leaves the Hub.
func SignToken(priv ed25519.PrivateKey, c Claims) string {
	payload, _ := json.Marshal(c)
	sig := ed25519.Sign(priv, append([]byte(tokenDomain), payload...))
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// VerifyToken checks signature, expiry and shape.
func VerifyToken(pub ed25519.PublicKey, token string, now time.Time) (Claims, error) {
	var c Claims
	if len(token) > 1024 || len(pub) != ed25519.PublicKeySize {
		return c, ErrToken
	}
	p, s, ok := strings.Cut(token, ".")
	if !ok {
		return c, ErrToken
	}
	payload, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		return c, ErrToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return c, ErrToken
	}
	if !ed25519.Verify(pub, append([]byte(tokenDomain), payload...), sig) {
		return c, ErrToken
	}
	if json.Unmarshal(payload, &c) != nil {
		return Claims{}, ErrToken
	}
	if (c.Scope != ScopePut && c.Scope != ScopeGet) || !validID(c.FileID) || c.Subject == "" || len(c.Subject) > 64 {
		return Claims{}, ErrToken
	}
	if now.Unix() >= c.Expires {
		return Claims{}, ErrToken
	}
	return c, nil
}
