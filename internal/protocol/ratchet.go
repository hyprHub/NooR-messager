package protocol

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	// MaxSkip bounds how many message keys may be skipped in one chain.
	MaxSkip = 1000
	// MaxSkippedTotal bounds stored skipped keys, limiting memory abuse.
	MaxSkippedTotal = 2000
	headerLen       = 40
)

var (
	ErrDecrypt = errors.New("message authentication failed")
	ErrTooMany = errors.New("too many skipped messages")
	ErrNoSend  = errors.New("session cannot send before receiving a message")
)

// Header travels in the clear but is authenticated as associated data.
type Header struct {
	DH []byte // sender's current ratchet public key
	PN uint32 // length of previous sending chain
	N  uint32 // message number in current chain
}

func (h Header) bytes() []byte {
	out := make([]byte, headerLen)
	copy(out, h.DH)
	binary.BigEndian.PutUint32(out[32:], h.PN)
	binary.BigEndian.PutUint32(out[36:], h.N)
	return out
}

type skipKey struct {
	dh string
	n  uint32
}

// Session is one side of a Double Ratchet conversation with one peer device.
type Session struct {
	dhs          *ecdh.PrivateKey
	dhr          *ecdh.PublicKey
	rk, cks, ckr []byte
	ns, nr, pn   uint32
	skipped      map[skipKey][]byte
	ad           []byte
}

func kdfRK(rk, dhOut []byte) (newRK, ck []byte, err error) {
	out := make([]byte, 64)
	if _, err = io.ReadFull(hkdf.New(sha256.New, dhOut, rk, []byte("NOOR-DR-RK-v1")), out); err != nil {
		return
	}
	return out[:32], out[32:], nil
}

func kdfCK(ck []byte) (newCK, mk []byte) {
	a := hmac.New(sha256.New, ck)
	a.Write([]byte{0x02})
	b := hmac.New(sha256.New, ck)
	b.Write([]byte{0x01})
	return a.Sum(nil), b.Sum(nil)
}

func aead(mk []byte) (cipherAEAD interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}, nonce []byte, err error) {
	buf := make([]byte, 32+chacha20poly1305.NonceSizeX)
	if _, err = io.ReadFull(hkdf.New(sha256.New, mk, make([]byte, 32), []byte("NOOR-DR-MK-v1")), buf); err != nil {
		return
	}
	c, err := chacha20poly1305.NewX(buf[:32])
	return c, buf[32:], err
}

// NewInitiator starts a session after InitiateX3DH; peerSPK is the receiver's signed prekey.
func NewInitiator(sk, ad, peerSPK []byte) (*Session, error) {
	pub, err := ecdh.X25519().NewPublicKey(peerSPK)
	if err != nil {
		return nil, err
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	out, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	rk, cks, err := kdfRK(sk, out)
	if err != nil {
		return nil, err
	}
	return &Session{dhs: priv, dhr: pub, rk: rk, cks: cks, skipped: map[skipKey][]byte{}, ad: append([]byte{}, ad...)}, nil
}

// NewResponder starts a session after AcceptX3DH; spk is the signed prekey private key.
func NewResponder(sk, ad []byte, spk *ecdh.PrivateKey) *Session {
	return &Session{dhs: spk, rk: append([]byte{}, sk...), skipped: map[skipKey][]byte{}, ad: append([]byte{}, ad...)}
}

// Encrypt returns the wire message (header || ciphertext).
func (s *Session) Encrypt(plaintext []byte) ([]byte, error) {
	if s.cks == nil {
		return nil, ErrNoSend
	}
	var mk []byte
	s.cks, mk = kdfCK(s.cks)
	h := Header{DH: s.dhs.PublicKey().Bytes(), PN: s.pn, N: s.ns}
	s.ns++
	c, nonce, err := aead(mk)
	if err != nil {
		return nil, err
	}
	hb := h.bytes()
	ct := c.Seal(nil, nonce, plaintext, append(append([]byte{}, s.ad...), hb...))
	return append(hb, ct...), nil
}

func (s *Session) clone() *Session {
	c := *s
	c.skipped = make(map[skipKey][]byte, len(s.skipped))
	for k, v := range s.skipped {
		c.skipped[k] = v
	}
	return &c
}

func (s *Session) skipTo(until uint32) error {
	if s.ckr == nil {
		return nil
	}
	if until <= s.nr {
		return nil
	}
	if until-s.nr > MaxSkip || len(s.skipped)+int(until-s.nr) > MaxSkippedTotal {
		return ErrTooMany
	}
	for s.nr < until {
		var mk []byte
		s.ckr, mk = kdfCK(s.ckr)
		s.skipped[skipKey{string(s.dhr.Bytes()), s.nr}] = mk
		s.nr++
	}
	return nil
}

// Decrypt authenticates and decrypts a wire message. Session state changes
// only if decryption succeeds, so forged messages cannot desynchronise it.
func (s *Session) Decrypt(wire []byte) ([]byte, error) {
	if len(wire) < headerLen+chacha20poly1305.Overhead {
		return nil, ErrDecrypt
	}
	h := Header{DH: wire[:32], PN: binary.BigEndian.Uint32(wire[32:]), N: binary.BigEndian.Uint32(wire[36:])}
	hb, ct := wire[:headerLen], wire[headerLen:]
	if _, err := ecdh.X25519().NewPublicKey(h.DH); err != nil {
		return nil, ErrDecrypt
	}
	aad := append(append([]byte{}, s.ad...), hb...)

	if mk, ok := s.skipped[skipKey{string(h.DH), h.N}]; ok {
		pt, err := open(mk, ct, aad)
		if err != nil {
			return nil, err
		}
		delete(s.skipped, skipKey{string(h.DH), h.N})
		return pt, nil
	}
	c := s.clone()
	if c.dhr == nil || string(c.dhr.Bytes()) != string(h.DH) {
		if err := c.skipTo(h.PN); err != nil {
			return nil, err
		}
		if err := c.dhRatchet(h.DH); err != nil {
			return nil, ErrDecrypt
		}
	}
	if err := c.skipTo(h.N); err != nil {
		return nil, err
	}
	if c.ckr == nil || h.N < c.nr {
		return nil, ErrDecrypt // replayed or already-consumed message
	}
	var mk []byte
	c.ckr, mk = kdfCK(c.ckr)
	c.nr++
	pt, err := open(mk, ct, aad)
	if err != nil {
		return nil, err
	}
	*s = *c
	return pt, nil
}

func open(mk, ct, aad []byte) ([]byte, error) {
	c, nonce, err := aead(mk)
	if err != nil {
		return nil, err
	}
	pt, err := c.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

func (s *Session) dhRatchet(theirs []byte) error {
	pub, err := ecdh.X25519().NewPublicKey(theirs)
	if err != nil {
		return err
	}
	s.pn, s.ns, s.nr = s.ns, 0, 0
	s.dhr = pub
	out, err := s.dhs.ECDH(pub)
	if err != nil {
		return err
	}
	if s.rk, s.ckr, err = kdfRK(s.rk, out); err != nil {
		return err
	}
	if s.dhs, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return err
	}
	out, err = s.dhs.ECDH(pub)
	if err != nil {
		return err
	}
	s.rk, s.cks, err = kdfRK(s.rk, out)
	return err
}

type sessionJSON struct {
	DHS, DHR, RK, CKS, CKR, AD []byte
	NS, NR, PN                 uint32
	Skipped                    []skippedJSON
}
type skippedJSON struct {
	DH  []byte
	N   uint32
	Key []byte
}

// Marshal serialises the session. The result contains secret keys: encrypt it
// before writing it anywhere.
func (s *Session) Marshal() ([]byte, error) {
	j := sessionJSON{DHS: s.dhs.Bytes(), RK: s.rk, CKS: s.cks, CKR: s.ckr, AD: s.ad, NS: s.ns, NR: s.nr, PN: s.pn}
	if s.dhr != nil {
		j.DHR = s.dhr.Bytes()
	}
	for k, v := range s.skipped {
		j.Skipped = append(j.Skipped, skippedJSON{[]byte(k.dh), k.n, v})
	}
	return json.Marshal(j)
}

func UnmarshalSession(b []byte) (*Session, error) {
	var j sessionJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, err
	}
	dhs, err := ecdh.X25519().NewPrivateKey(j.DHS)
	if err != nil || len(j.RK) != 32 {
		return nil, errors.New("invalid session state")
	}
	s := &Session{dhs: dhs, rk: j.RK, cks: j.CKS, ckr: j.CKR, ad: j.AD, ns: j.NS, nr: j.NR, pn: j.PN, skipped: map[skipKey][]byte{}}
	if len(j.DHR) > 0 {
		if s.dhr, err = ecdh.X25519().NewPublicKey(j.DHR); err != nil {
			return nil, err
		}
	}
	for _, k := range j.Skipped {
		s.skipped[skipKey{string(k.DH), k.N}] = k.Key
	}
	return s, nil
}
