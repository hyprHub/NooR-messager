// Package protocol implements the NOOR pairwise E2EE protocol: X3DH key
// agreement followed by the Double Ratchet, both as published by Signal
// (https://signal.org/docs/specifications/x3dh/ and .../doubleratchet/),
// built only from standard primitives (X25519, Ed25519, HKDF-SHA256,
// HMAC-SHA256, XChaCha20-Poly1305). It is NOT an audited implementation.
package protocol

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"

	"noor/internal/identity"
)

// PreKeyBundle is the public material a device publishes so others can start
// a session while it is offline.
type PreKeyBundle struct {
	IdentitySign    []byte `json:"identity_sign"` // Ed25519 public key
	IdentityDH      []byte `json:"identity_dh"`   // X25519 public key
	SignedPreKeyID  uint32 `json:"signed_prekey_id"`
	SignedPreKey    []byte `json:"signed_prekey"`
	SignedPreKeySig []byte `json:"signed_prekey_sig"`
	OneTimePreKeyID uint32 `json:"one_time_prekey_id,omitempty"` // 0 = none
	OneTimePreKey   []byte `json:"one_time_prekey,omitempty"`
}

// InitialHeader is sent with the first message so the receiver can derive
// the same shared secret.
type InitialHeader struct {
	IdentityDH      []byte `json:"identity_dh"`
	Ephemeral       []byte `json:"ephemeral"`
	SignedPreKeyID  uint32 `json:"signed_prekey_id"`
	OneTimePreKeyID uint32 `json:"one_time_prekey_id,omitempty"`
}

// LocalPreKeys holds the private halves of a device's prekeys.
type LocalPreKeys struct {
	SignedID  uint32
	Signed    *ecdh.PrivateKey
	SignedSig []byte
	OneTime   map[uint32]*ecdh.PrivateKey
}

func spkMessage(identityDH []byte, id uint32, spk []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], id)
	out := []byte("noor-spk-v1")
	out = append(out, identityDH...)
	out = append(out, n[:]...)
	return append(out, spk...)
}

// NewPreKeys creates a signed prekey and count one-time prekeys (ids 1..count).
func NewPreKeys(id *identity.Identity, signedID uint32, count int) (*LocalPreKeys, error) {
	if signedID == 0 {
		return nil, errors.New("signed prekey id must be non-zero")
	}
	spk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	l := &LocalPreKeys{SignedID: signedID, Signed: spk, OneTime: map[uint32]*ecdh.PrivateKey{}}
	l.SignedSig = ed25519.Sign(id.SigningPrivate, spkMessage(id.ExchangePublic.Bytes(), signedID, spk.PublicKey().Bytes()))
	for i := 1; i <= count; i++ {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		l.OneTime[uint32(i)] = k
	}
	return l, nil
}

// Bundle returns the public bundle, optionally including one-time prekey otpkID (0 = none).
func (l *LocalPreKeys) Bundle(id *identity.Identity, otpkID uint32) (PreKeyBundle, error) {
	b := PreKeyBundle{
		IdentitySign: id.SigningPublic, IdentityDH: id.ExchangePublic.Bytes(),
		SignedPreKeyID: l.SignedID, SignedPreKey: l.Signed.PublicKey().Bytes(), SignedPreKeySig: l.SignedSig,
	}
	if otpkID != 0 {
		k, ok := l.OneTime[otpkID]
		if !ok {
			return b, fmt.Errorf("unknown one-time prekey %d", otpkID)
		}
		b.OneTimePreKeyID, b.OneTimePreKey = otpkID, k.PublicKey().Bytes()
	}
	return b, nil
}

// Verify checks the signed prekey signature. Callers must separately confirm
// that IdentitySign belongs to the intended person/device (fingerprint check).
func (b PreKeyBundle) Verify() error {
	if len(b.IdentitySign) != ed25519.PublicKeySize || len(b.IdentityDH) != 32 || len(b.SignedPreKey) != 32 {
		return errors.New("malformed prekey bundle")
	}
	if !ed25519.Verify(b.IdentitySign, spkMessage(b.IdentityDH, b.SignedPreKeyID, b.SignedPreKey), b.SignedPreKeySig) {
		return errors.New("invalid signed prekey signature")
	}
	if (b.OneTimePreKeyID == 0) != (len(b.OneTimePreKey) == 0) || (len(b.OneTimePreKey) != 0 && len(b.OneTimePreKey) != 32) {
		return errors.New("malformed one-time prekey")
	}
	return nil
}

func dh(priv *ecdh.PrivateKey, pub []byte) ([]byte, error) {
	p, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(p) // rejects low-order points (all-zero output)
}

func x3dhKDF(parts ...[]byte) ([]byte, error) {
	ikm := bytes.Repeat([]byte{0xFF}, 32)
	for _, p := range parts {
		ikm = append(ikm, p...)
	}
	sk := make([]byte, 32)
	_, err := io.ReadFull(hkdf.New(sha256.New, ikm, make([]byte, 32), []byte("NOOR-X3DH-v1")), sk)
	return sk, err
}

// InitiateX3DH is run by the sender. It returns the shared secret, the
// associated data (IK_a || IK_b), and the header to send with the first message.
func InitiateX3DH(self *identity.Identity, b PreKeyBundle) (sk, ad []byte, hdr InitialHeader, err error) {
	if err = b.Verify(); err != nil {
		return
	}
	ek, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	d1, err := dh(self.ExchangePrivate, b.SignedPreKey)
	if err != nil {
		return
	}
	d2, err := dh(ek, b.IdentityDH)
	if err != nil {
		return
	}
	d3, err := dh(ek, b.SignedPreKey)
	if err != nil {
		return
	}
	parts := [][]byte{d1, d2, d3}
	if b.OneTimePreKeyID != 0 {
		d4, e := dh(ek, b.OneTimePreKey)
		if e != nil {
			err = e
			return
		}
		parts = append(parts, d4)
	}
	if sk, err = x3dhKDF(parts...); err != nil {
		return
	}
	ad = append(append([]byte{}, self.ExchangePublic.Bytes()...), b.IdentityDH...)
	hdr = InitialHeader{IdentityDH: self.ExchangePublic.Bytes(), Ephemeral: ek.PublicKey().Bytes(), SignedPreKeyID: b.SignedPreKeyID, OneTimePreKeyID: b.OneTimePreKeyID}
	return
}

// AcceptX3DH is run by the receiver of the first message. The one-time prekey
// used is deleted, so a replayed initial message fails.
func AcceptX3DH(self *identity.Identity, keys *LocalPreKeys, h InitialHeader) (sk, ad []byte, err error) {
	if h.SignedPreKeyID != keys.SignedID {
		return nil, nil, errors.New("unknown signed prekey")
	}
	d1, err := dh(keys.Signed, h.IdentityDH)
	if err != nil {
		return nil, nil, err
	}
	d2, err := dh(self.ExchangePrivate, h.Ephemeral)
	if err != nil {
		return nil, nil, err
	}
	d3, err := dh(keys.Signed, h.Ephemeral)
	if err != nil {
		return nil, nil, err
	}
	parts := [][]byte{d1, d2, d3}
	if h.OneTimePreKeyID != 0 {
		otk, ok := keys.OneTime[h.OneTimePreKeyID]
		if !ok {
			return nil, nil, errors.New("one-time prekey unknown or already used")
		}
		d4, err := dh(otk, h.Ephemeral)
		if err != nil {
			return nil, nil, err
		}
		parts = append(parts, d4)
		delete(keys.OneTime, h.OneTimePreKeyID)
	}
	if sk, err = x3dhKDF(parts...); err != nil {
		return nil, nil, err
	}
	ad = append(append([]byte{}, h.IdentityDH...), self.ExchangePublic.Bytes()...)
	return sk, ad, nil
}
