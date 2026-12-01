package transfer

import (
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

// AEADFactory builds an AEAD from a 32-byte key. Production code uses
// xchacha.Factory (XChaCha20-Poly1305). The AEAD must have a nonce of at
// least 12 bytes.
type AEADFactory func(key []byte) (cipher.AEAD, error)

const aadLabel = "NOOR-FILE-v1"

// chunkCipher seals and opens the chunks of one file.
type chunkCipher struct {
	aead   cipher.AEAD
	prefix []byte
	fileID []byte
	m      *Manifest
}

func newChunkCipher(f AEADFactory, key []byte, m *Manifest) (*chunkCipher, error) {
	if err := m.checkParams(); err != nil {
		return nil, err
	}
	if len(key) != KeySize {
		return nil, fmt.Errorf("%w: bad key length", ErrManifest)
	}
	aead, err := f(key)
	if err != nil {
		return nil, err
	}
	if aead.NonceSize() < 12 {
		return nil, fmt.Errorf("transfer: AEAD nonce too short")
	}
	if len(m.NoncePrefix) != aead.NonceSize()-8 {
		return nil, fmt.Errorf("%w: bad nonce prefix length", ErrManifest)
	}
	id, err := hex.DecodeString(m.FileID)
	if err != nil {
		return nil, fmt.Errorf("%w: bad file id", ErrManifest)
	}
	return &chunkCipher{aead: aead, prefix: m.NoncePrefix, fileID: id, m: m}, nil
}

// nonce = prefix || big-endian chunk index. Safe because the key is unique to
// this file and each index is sealed with exactly one plaintext.
func (c *chunkCipher) nonce(i int) []byte {
	n := make([]byte, 0, c.aead.NonceSize())
	n = append(n, c.prefix...)
	return binary.BigEndian.AppendUint64(n, uint64(i))
}

// aad binds the chunk to its file, geometry and position.
func (c *chunkCipher) aad(i int) []byte {
	a := make([]byte, 0, len(aadLabel)+len(c.fileID)+4+8+8)
	a = append(a, aadLabel...)
	a = append(a, c.fileID...)
	a = binary.BigEndian.AppendUint32(a, uint32(c.m.ChunkSize))
	a = binary.BigEndian.AppendUint64(a, uint64(c.m.Size))
	return binary.BigEndian.AppendUint64(a, uint64(i))
}

func (c *chunkCipher) seal(i int, plain []byte) []byte {
	return c.aead.Seal(nil, c.nonce(i), plain, c.aad(i))
}

func (c *chunkCipher) open(i int, ct []byte) ([]byte, error) {
	pt, err := c.aead.Open(nil, c.nonce(i), ct, c.aad(i))
	if err != nil {
		return nil, fmt.Errorf("%w: chunk %d failed authentication", ErrIntegrity, i)
	}
	if int64(len(pt)) != c.m.PlainLen(i) {
		return nil, fmt.Errorf("%w: chunk %d has wrong length", ErrIntegrity, i)
	}
	return pt, nil
}

// cipherLen is the ciphertext length of chunk i.
func (c *chunkCipher) cipherLen(i int) int64 {
	return c.m.PlainLen(i) + int64(c.aead.Overhead())
}
