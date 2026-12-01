package events

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/hkdf"

	cryptobox "noor/internal/crypto"
	"noor/internal/identity"
)

const ProtocolVersion uint8 = 1

type EventType string

const (
	TypeMessageCreated      EventType = "MessageCreated"
	TypeMessageEdited       EventType = "MessageEdited"
	TypeMessageDeleted      EventType = "MessageDeleted"
	TypeReactionAdded       EventType = "ReactionAdded"
	TypeReactionRemoved     EventType = "ReactionRemoved"
	TypeMemberAdded         EventType = "MemberAdded"
	TypeMemberRemoved       EventType = "MemberRemoved"
	TypeConversationUpdated EventType = "ConversationUpdated"
	TypeDeviceAdded         EventType = "DeviceAdded"
	TypeDeviceRevoked       EventType = "DeviceRevoked"
)

// ValidEventType checks whether t is one of the 10 supported event types.
func ValidEventType(t EventType) bool {
	switch t {
	case TypeMessageCreated, TypeMessageEdited, TypeMessageDeleted,
		TypeReactionAdded, TypeReactionRemoved, TypeMemberAdded,
		TypeMemberRemoved, TypeConversationUpdated, TypeDeviceAdded, TypeDeviceRevoked:
		return true
	default:
		return false
	}
}

// Event is an immutable, signed, causally-ordered conversation event.
type Event struct {
	EventID           string    `json:"event_id"`
	ConversationID    string    `json:"conversation_id"`
	AuthorID          string    `json:"author_id"`
	DeviceID          string    `json:"device_id"`
	DeviceSeq         uint64    `json:"device_seq"`
	LamportTS         uint64    `json:"lamport_ts"`
	WallTS            int64     `json:"wall_ts"`
	Type              EventType `json:"event_type"`
	TargetEventID     string    `json:"target_event_id,omitempty"`
	PayloadNonce      []byte    `json:"payload_nonce"`
	PayloadCiphertext []byte    `json:"payload_ciphertext"`
	ProtocolVersion   uint8     `json:"protocol_version"`
	Signature         []byte    `json:"signature"`
}

// NewID generates a random 128-bit hex identifier.
func NewID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func eventSignBytes(e *Event) []byte {
	var buf bytes.Buffer
	buf.WriteString("noor-event-v1\x00")
	buf.WriteString(e.EventID)
	buf.WriteByte(0)
	buf.WriteString(e.ConversationID)
	buf.WriteByte(0)
	buf.WriteString(e.AuthorID)
	buf.WriteByte(0)
	buf.WriteString(e.DeviceID)
	buf.WriteByte(0)
	var num [8]byte
	binary.BigEndian.PutUint64(num[:], e.DeviceSeq)
	buf.Write(num[:])
	binary.BigEndian.PutUint64(num[:], e.LamportTS)
	buf.Write(num[:])
	binary.BigEndian.PutUint64(num[:], uint64(e.WallTS))
	buf.Write(num[:])
	buf.WriteString(string(e.Type))
	buf.WriteByte(0)
	buf.WriteString(e.TargetEventID)
	buf.WriteByte(0)
	buf.WriteByte(e.ProtocolVersion)
	buf.Write(e.PayloadNonce)
	buf.Write(e.PayloadCiphertext)
	return buf.Bytes()
}

// Sign signs the event with the device's Ed25519 private key.
func (e *Event) Sign(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("invalid ed25519 private key")
	}
	if !ValidEventType(e.Type) {
		return fmt.Errorf("unsupported event type: %s", e.Type)
	}
	if e.ProtocolVersion == 0 {
		e.ProtocolVersion = ProtocolVersion
	}
	e.Signature = ed25519.Sign(priv, eventSignBytes(e))
	return nil
}

// Verify checks the event fields and Ed25519 signature against pub.
func (e *Event) Verify(pub ed25519.PublicKey) error {
	if e == nil {
		return errors.New("nil event")
	}
	if e.ProtocolVersion != ProtocolVersion {
		return fmt.Errorf("unsupported event protocol version: %d", e.ProtocolVersion)
	}
	if !ValidEventType(e.Type) {
		return fmt.Errorf("unsupported event type: %s", e.Type)
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid ed25519 public key")
	}
	if !ed25519.Verify(pub, eventSignBytes(e), e.Signature) {
		return errors.New("invalid event signature")
	}
	return nil
}

// Envelope is the end-to-end encrypted, signed wire & relay container.
// Relays inspect only routing/expiration metadata and cannot decrypt Ciphertext.
type Envelope struct {
	MessageID          string                      `json:"message_id"`
	SenderID           string                      `json:"sender_id"`
	SenderDeviceID     string                      `json:"sender_device_id"`
	RecipientRoutingID string                      `json:"recipient_routing_id"`
	SenderSigningPub   []byte                      `json:"sender_signing_pub"`
	DeviceCert         *identity.DeviceCertificate `json:"device_cert,omitempty"`
	EphemeralPub       []byte                      `json:"ephemeral_pub"`
	Nonce              []byte                      `json:"nonce"`
	Ciphertext         []byte                      `json:"ciphertext"`
	CreatedAt          int64                       `json:"created_at"`
	ExpiresAt          int64                       `json:"expires_at"`
	HopCount           int                         `json:"hop_count"`
	ProtocolVersion    uint8                       `json:"protocol_version"`
	Signature          []byte                      `json:"signature"`
}

func envelopeSignBytes(env *Envelope) []byte {
	var buf bytes.Buffer
	buf.WriteString("noor-envelope-v1\x00")
	buf.WriteString(env.MessageID)
	buf.WriteByte(0)
	buf.WriteString(env.SenderID)
	buf.WriteByte(0)
	buf.WriteString(env.SenderDeviceID)
	buf.WriteByte(0)
	buf.WriteString(env.RecipientRoutingID)
	buf.WriteByte(0)
	buf.Write(env.SenderSigningPub)
	buf.Write(env.EphemeralPub)
	buf.Write(env.Nonce)
	buf.Write(env.Ciphertext)
	var num [8]byte
	binary.BigEndian.PutUint64(num[:], uint64(env.CreatedAt))
	buf.Write(num[:])
	binary.BigEndian.PutUint64(num[:], uint64(env.ExpiresAt))
	buf.Write(num[:])
	buf.WriteByte(env.ProtocolVersion)
	return buf.Bytes()
}

// SealEnvelope encrypts plaintext for recipientExchangePub using ephemeral X25519 + HKDF-SHA256 + XChaCha20-Poly1305,
// binds associated routing metadata, and signs the envelope with senderDeviceSignPriv.
func SealEnvelope(
	msgID, senderID, senderDeviceID, recipientRoutingID string,
	senderDeviceSignPriv ed25519.PrivateKey,
	senderDeviceSignPub ed25519.PublicKey,
	cert *identity.DeviceCertificate,
	recipientExchangePub *ecdh.PublicKey,
	plaintext []byte,
	ttl time.Duration,
) (*Envelope, error) {
	if recipientExchangePub == nil {
		return nil, errors.New("recipient exchange public key is required")
	}
	if len(senderDeviceSignPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid sender signing key")
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral key: %w", err)
	}
	shared, err := eph.ECDH(recipientExchangePub)
	if err != nil {
		return nil, fmt.Errorf("ecdh: %w", err)
	}
	salt := sha256.Sum256(append(eph.PublicKey().Bytes(), recipientExchangePub.Bytes()...))
	kdf := hkdf.New(sha256.New, shared, salt[:], []byte("noor-e2ee-envelope-v1"))
	aeadKey := make([]byte, 32)
	if _, err := io.ReadFull(kdf, aeadKey); err != nil {
		return nil, err
	}
	defer func() {
		for i := range aeadKey {
			aeadKey[i] = 0
		}
		for i := range shared {
			shared[i] = 0
		}
	}()

	now := time.Now()
	if ttl <= 0 {
		ttl = 72 * time.Hour
	}
	aad := []byte(msgID + "|" + senderID + "|" + recipientRoutingID)
	nonce, ct, err := cryptobox.Encrypt(aeadKey, plaintext, aad)
	if err != nil {
		return nil, err
	}
	env := &Envelope{
		MessageID:          msgID,
		SenderID:           senderID,
		SenderDeviceID:     senderDeviceID,
		RecipientRoutingID: recipientRoutingID,
		SenderSigningPub:   append([]byte(nil), senderDeviceSignPub...),
		DeviceCert:         cert,
		EphemeralPub:       eph.PublicKey().Bytes(),
		Nonce:              nonce,
		Ciphertext:         ct,
		CreatedAt:          now.Unix(),
		ExpiresAt:          now.Add(ttl).Unix(),
		HopCount:           0,
		ProtocolVersion:    ProtocolVersion,
	}
	env.Signature = ed25519.Sign(senderDeviceSignPriv, envelopeSignBytes(env))
	return env, nil
}

// VerifyEnvelope validates protocol version, expiration, hop count, device certificate, and Ed25519 signature.
func VerifyEnvelope(env *Envelope, now time.Time, maxHops int) error {
	if env == nil {
		return errors.New("nil envelope")
	}
	if env.ProtocolVersion != ProtocolVersion {
		return fmt.Errorf("unsupported protocol version: %d", env.ProtocolVersion)
	}
	if env.MessageID == "" || env.SenderID == "" || env.RecipientRoutingID == "" {
		return errors.New("missing required envelope identifiers")
	}
	if maxHops > 0 && env.HopCount > maxHops {
		return fmt.Errorf("hop limit exceeded: %d > %d", env.HopCount, maxHops)
	}
	if env.ExpiresAt <= now.Unix() {
		return errors.New("envelope expired")
	}
	if len(env.SenderSigningPub) != ed25519.PublicKeySize {
		return errors.New("invalid sender signing public key")
	}
	if env.DeviceCert != nil {
		if err := identity.VerifyDeviceCertificate(env.DeviceCert); err != nil {
			return fmt.Errorf("invalid device certificate: %w", err)
		}
		if env.DeviceCert.UserID != env.SenderID || env.DeviceCert.DeviceID != env.SenderDeviceID {
			return errors.New("device certificate identity mismatch")
		}
		if !bytes.Equal(env.DeviceCert.DeviceSigningPub, env.SenderSigningPub) {
			return errors.New("device certificate key mismatch")
		}
	}
	if !ed25519.Verify(env.SenderSigningPub, envelopeSignBytes(env), env.Signature) {
		return errors.New("invalid envelope signature")
	}
	return nil
}

// OpenEnvelope verifies and decrypts an Envelope using the recipient's X25519 private key.
func OpenEnvelope(env *Envelope, recipientExchangePriv *ecdh.PrivateKey, now time.Time) ([]byte, error) {
	if err := VerifyEnvelope(env, now, 0); err != nil {
		return nil, err
	}
	if recipientExchangePriv == nil {
		return nil, errors.New("nil recipient private key")
	}
	ephPub, err := ecdh.X25519().NewPublicKey(env.EphemeralPub)
	if err != nil {
		return nil, fmt.Errorf("invalid ephemeral key: %w", err)
	}
	shared, err := recipientExchangePriv.ECDH(ephPub)
	if err != nil {
		return nil, fmt.Errorf("ecdh: %w", err)
	}
	salt := sha256.Sum256(append(ephPub.Bytes(), recipientExchangePriv.PublicKey().Bytes()...))
	kdf := hkdf.New(sha256.New, shared, salt[:], []byte("noor-e2ee-envelope-v1"))
	aeadKey := make([]byte, 32)
	if _, err := io.ReadFull(kdf, aeadKey); err != nil {
		return nil, err
	}
	defer func() {
		for i := range aeadKey {
			aeadKey[i] = 0
		}
		for i := range shared {
			shared[i] = 0
		}
	}()
	aad := []byte(env.MessageID + "|" + env.SenderID + "|" + env.RecipientRoutingID)
	return cryptobox.Decrypt(aeadKey, env.Nonce, env.Ciphertext, aad)
}

// DeliveryAck is a signed receipt confirming delivery or read status.
type DeliveryAck struct {
	MessageID       string `json:"message_id"`
	RecipientID     string `json:"recipient_id"`
	DeviceID        string `json:"device_id"`
	Status          string `json:"status"` // "relayed", "delivered", "read"
	Timestamp       int64  `json:"timestamp"`
	SignerPublicKey []byte `json:"signer_public_key"`
	Signature       []byte `json:"signature"`
}

func ackSignBytes(a *DeliveryAck) []byte {
	var buf bytes.Buffer
	buf.WriteString("noor-ack-v1\x00")
	buf.WriteString(a.MessageID)
	buf.WriteByte(0)
	buf.WriteString(a.RecipientID)
	buf.WriteByte(0)
	buf.WriteString(a.DeviceID)
	buf.WriteByte(0)
	buf.WriteString(a.Status)
	buf.WriteByte(0)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(a.Timestamp))
	buf.Write(ts[:])
	return buf.Bytes()
}

// SignAck signs a DeliveryAck with the recipient's Ed25519 private key.
func SignAck(msgID, recipientID, deviceID, status string, priv ed25519.PrivateKey, pub ed25519.PublicKey) (*DeliveryAck, error) {
	if len(priv) != ed25519.PrivateKeySize || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid signing key")
	}
	ack := &DeliveryAck{
		MessageID:       msgID,
		RecipientID:     recipientID,
		DeviceID:        deviceID,
		Status:          status,
		Timestamp:       time.Now().Unix(),
		SignerPublicKey: append([]byte(nil), pub...),
	}
	ack.Signature = ed25519.Sign(priv, ackSignBytes(ack))
	return ack, nil
}

// VerifyAck verifies a DeliveryAck signature.
func VerifyAck(ack *DeliveryAck) error {
	if ack == nil || len(ack.SignerPublicKey) != ed25519.PublicKeySize {
		return errors.New("invalid ack")
	}
	if !ed25519.Verify(ack.SignerPublicKey, ackSignBytes(ack), ack.Signature) {
		return errors.New("invalid ack signature")
	}
	return nil
}

// MarshalJSON helper for Envelope.
func (e *Envelope) Marshal() ([]byte, error) { return json.Marshal(e) }

// UnmarshalEnvelope parses JSON envelope bytes safely.
func UnmarshalEnvelope(data []byte) (*Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, err
	}
	return &env, nil
}
