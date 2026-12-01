package transfer

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
)

// Prepare reads src once, generating a fresh file key and manifest. Nothing is
// uploaded and no ciphertext is kept: chunks are re-sealed deterministically
// during Upload and checked against the hashes recorded here.
//
// chunkSize 0 selects DefaultChunkSize.
func Prepare(f AEADFactory, name string, src io.ReaderAt, size int64, chunkSize int) (*Attachment, error) {
	if chunkSize == 0 {
		chunkSize = DefaultChunkSize
	}
	key := make([]byte, KeySize)
	id := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, id); err != nil {
		return nil, err
	}
	probe, err := f(key)
	if err != nil {
		return nil, err
	}
	if probe.NonceSize() < 12 {
		return nil, fmt.Errorf("transfer: AEAD nonce too short")
	}
	prefix := make([]byte, probe.NonceSize()-8)
	if _, err := io.ReadFull(rand.Reader, prefix); err != nil {
		return nil, err
	}
	m := Manifest{
		Version:     Version,
		FileID:      hex.EncodeToString(id),
		Name:        SanitizeName(name),
		Size:        size,
		ChunkSize:   chunkSize,
		NoncePrefix: prefix,
	}
	cc, err := newChunkCipher(f, key, &m)
	if err != nil {
		return nil, err
	}
	count := ChunkCount(size, chunkSize)
	m.ChunkHashes = make([][]byte, count)
	plainHash := sha256.New()
	buf := make([]byte, chunkSize)
	for i := 0; i < count; i++ {
		n := m.PlainLen(i)
		chunk := buf[:n]
		if _, err := io.ReadFull(io.NewSectionReader(src, int64(i)*int64(chunkSize), n), chunk); err != nil {
			return nil, fmt.Errorf("transfer: reading chunk %d: %w", i, err)
		}
		plainHash.Write(chunk)
		sum := sha256.Sum256(cc.seal(i, chunk))
		m.ChunkHashes[i] = sum[:]
	}
	m.PlainSHA256 = plainHash.Sum(nil)
	a := &Attachment{Manifest: m, Key: key}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	return a, nil
}
