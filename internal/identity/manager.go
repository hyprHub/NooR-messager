package identity

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// DeviceCertificate binds a device's Ed25519 and X25519 public keys to a user's
// root Ed25519 identity. Any peer can verify it offline without a central server.
type DeviceCertificate struct {
	UserID            string `json:"user_id"`
	DeviceID          string `json:"device_id"`
	DeviceName        string `json:"device_name"`
	UserSigningPub    []byte `json:"user_signing_pub"`
	DeviceSigningPub  []byte `json:"device_signing_pub"`
	DeviceExchangePub []byte `json:"device_exchange_pub"`
	IssuedAt          int64  `json:"issued_at"`
	Signature         []byte `json:"signature"`
}

// DeviceRevocation is a signed statement by the user's root key revoking a device.
type DeviceRevocation struct {
	UserID         string `json:"user_id"`
	DeviceID       string `json:"device_id"`
	RevokedAt      int64  `json:"revoked_at"`
	Reason         string `json:"reason"`
	UserSigningPub []byte `json:"user_signing_pub"`
	Signature      []byte `json:"signature"`
}

// DeriveNoorID returns the stable human-readable NOOR ID from an Ed25519 public key.
func DeriveNoorID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "NOOR-" + hex.EncodeToString(sum[:8])
}

// DeriveDeviceID returns a deterministic device identifier from a device signing key.
func DeriveDeviceID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "DEV-" + hex.EncodeToString(sum[:8])
}

func deviceCertPayload(c *DeviceCertificate) []byte {
	var buf bytes.Buffer
	buf.WriteString("noor-device-cert-v1\x00")
	buf.WriteString(c.UserID)
	buf.WriteByte(0)
	buf.WriteString(c.DeviceID)
	buf.WriteByte(0)
	buf.WriteString(c.DeviceName)
	buf.WriteByte(0)
	buf.Write(c.UserSigningPub)
	buf.Write(c.DeviceSigningPub)
	buf.Write(c.DeviceExchangePub)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(c.IssuedAt))
	buf.Write(ts[:])
	return buf.Bytes()
}

func deviceRevokePayload(r *DeviceRevocation) []byte {
	var buf bytes.Buffer
	buf.WriteString("noor-device-revoke-v1\x00")
	buf.WriteString(r.UserID)
	buf.WriteByte(0)
	buf.WriteString(r.DeviceID)
	buf.WriteByte(0)
	buf.WriteString(r.Reason)
	buf.WriteByte(0)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(r.RevokedAt))
	buf.Write(ts[:])
	return buf.Bytes()
}

// AuthorizeDevice signs a DeviceCertificate using the user's root Ed25519 private key.
func AuthorizeDevice(userID string, userPriv ed25519.PrivateKey, userPub, devSignPub, devExchPub ed25519.PublicKey, deviceName string) (*DeviceCertificate, error) {
	if len(userPriv) != ed25519.PrivateKeySize || len(userPub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid user signing key")
	}
	if len(devSignPub) != ed25519.PublicKeySize || len(devExchPub) != 32 {
		return nil, errors.New("invalid device public keys")
	}
	if DeriveNoorID(userPub) != userID {
		return nil, errors.New("userID does not match user public key")
	}
	cert := &DeviceCertificate{
		UserID:            userID,
		DeviceID:          DeriveDeviceID(devSignPub),
		DeviceName:        deviceName,
		UserSigningPub:    append([]byte(nil), userPub...),
		DeviceSigningPub:  append([]byte(nil), devSignPub...),
		DeviceExchangePub: append([]byte(nil), devExchPub...),
		IssuedAt:          time.Now().Unix(),
	}
	cert.Signature = ed25519.Sign(userPriv, deviceCertPayload(cert))
	return cert, nil
}

// VerifyDeviceCertificate verifies the cryptographic binding of a device to a user.
func VerifyDeviceCertificate(cert *DeviceCertificate) error {
	if cert == nil {
		return errors.New("nil certificate")
	}
	if len(cert.UserSigningPub) != ed25519.PublicKeySize || len(cert.DeviceSigningPub) != ed25519.PublicKeySize {
		return errors.New("invalid public key length")
	}
	if len(cert.DeviceExchangePub) != 32 {
		return errors.New("invalid exchange key length")
	}
	if DeriveNoorID(cert.UserSigningPub) != cert.UserID {
		return errors.New("user_id mismatch")
	}
	if DeriveDeviceID(cert.DeviceSigningPub) != cert.DeviceID {
		return errors.New("device_id mismatch")
	}
	if !ed25519.Verify(cert.UserSigningPub, deviceCertPayload(cert), cert.Signature) {
		return errors.New("invalid device certificate signature")
	}
	return nil
}

// RevokeDevice creates a signed DeviceRevocation using the user's root key.
func RevokeDevice(userID string, userPriv ed25519.PrivateKey, userPub ed25519.PublicKey, deviceID, reason string) (*DeviceRevocation, error) {
	if len(userPriv) != ed25519.PrivateKeySize || len(userPub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid user signing key")
	}
	if DeriveNoorID(userPub) != userID {
		return nil, errors.New("userID mismatch")
	}
	rev := &DeviceRevocation{
		UserID:         userID,
		DeviceID:       deviceID,
		RevokedAt:      time.Now().Unix(),
		Reason:         reason,
		UserSigningPub: append([]byte(nil), userPub...),
	}
	rev.Signature = ed25519.Sign(userPriv, deviceRevokePayload(rev))
	return rev, nil
}

// VerifyDeviceRevocation verifies a signed DeviceRevocation.
func VerifyDeviceRevocation(rev *DeviceRevocation) error {
	if rev == nil {
		return errors.New("nil revocation")
	}
	if len(rev.UserSigningPub) != ed25519.PublicKeySize {
		return errors.New("invalid user public key")
	}
	if DeriveNoorID(rev.UserSigningPub) != rev.UserID {
		return errors.New("user_id mismatch")
	}
	if !ed25519.Verify(rev.UserSigningPub, deviceRevokePayload(rev), rev.Signature) {
		return errors.New("invalid revocation signature")
	}
	return nil
}

// RotateExchangeKey generates a fresh X25519 exchange keypair on an existing Identity.
func (i *Identity) RotateExchangeKey() error {
	if i == nil {
		return errors.New("nil identity")
	}
	xpriv, err := ecdh.X25519().GenerateKey(nil)
	if err != nil {
		return fmt.Errorf("rotate exchange key: %w", err)
	}
	i.ExchangePrivate = xpriv
	i.ExchangePublic = xpriv.PublicKey()
	return nil
}
