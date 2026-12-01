// Package transfer implements NOOR's encrypted, chunked, resumable file
// transfer.
//
// Design (see docs/TRANSFER.md):
//
//   - The sender picks a random 256-bit file key and encrypts every chunk with
//     an AEAD (XChaCha20-Poly1305 in production). The key and the Manifest
//     travel to the recipient inside an end-to-end encrypted message
//     (Attachment). The storage node only ever sees ciphertext chunks.
//   - Each chunk's nonce is nonce_prefix || index, and its associated data
//     binds the file ID, file size, chunk size and chunk index, so chunks
//     cannot be reordered, replayed into another file, truncated or extended
//     without detection.
//   - The Manifest carries SHA-256 of every ciphertext chunk and of the whole
//     plaintext. The recipient verifies each chunk before decrypting it and the
//     whole file before exposing it, so a malicious or faulty storage node
//     cannot silently alter content.
//
// This package depends only on the standard library. The AEAD is injected via
// AEADFactory; package xchacha provides the production factory.
package transfer

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// Version is the manifest format version.
	Version = 1
	// MinChunkSize and MaxChunkSize bound the plaintext chunk size.
	MinChunkSize     = 64 << 10
	MaxChunkSize     = 8 << 20
	DefaultChunkSize = 1 << 20
	// MaxFileSize is the largest file NOOR will transfer.
	MaxFileSize = 4 << 30
	// MaxChunks follows from MaxFileSize / MinChunkSize (+1 for rounding).
	MaxChunks = MaxFileSize/MinChunkSize + 1
	// KeySize is the file key length in bytes.
	KeySize = 32
	// MaxNameLen is the longest file name (bytes) a manifest may carry.
	MaxNameLen = 255
)

var (
	// ErrManifest means a manifest (or attachment) is malformed or inconsistent.
	ErrManifest = errors.New("transfer: invalid manifest")
	// ErrIntegrity means data did not match its recorded hash or tag.
	ErrIntegrity = errors.New("transfer: integrity check failed")
	// ErrExists means the destination file already exists.
	ErrExists = errors.New("transfer: destination already exists")
	// ErrSourceChanged means the source file changed after Prepare.
	ErrSourceChanged = errors.New("transfer: source file changed after it was prepared")
)

// Manifest describes an encrypted file. It contains no secret and is safe to
// show to a storage node, but is normally delivered inside an E2EE message.
type Manifest struct {
	Version     int      `json:"v"`
	FileID      string   `json:"file_id"` // 32 lowercase hex chars (16 random bytes)
	Name        string   `json:"name"`
	Size        int64    `json:"size"`
	ChunkSize   int      `json:"chunk_size"`
	NoncePrefix []byte   `json:"nonce_prefix"`
	PlainSHA256 []byte   `json:"plain_sha256"`
	ChunkHashes [][]byte `json:"chunk_hashes"` // SHA-256 of each ciphertext chunk
}

// Attachment is what the sender puts into the E2EE message: the manifest plus
// the secret file key. Never log it and never send it to a server.
type Attachment struct {
	Manifest Manifest `json:"manifest"`
	Key      []byte   `json:"key"`
}

// ChunkCount returns the number of chunks for a file. An empty file still has
// one (empty) chunk so that its authentication tag exists.
func ChunkCount(size int64, chunkSize int) int {
	if size <= 0 {
		return 1
	}
	return int((size + int64(chunkSize) - 1) / int64(chunkSize))
}

// PlainLen returns the plaintext length of chunk i.
func (m *Manifest) PlainLen(i int) int64 {
	off := int64(i) * int64(m.ChunkSize)
	rest := m.Size - off
	if rest < 0 {
		return 0
	}
	if rest > int64(m.ChunkSize) {
		return int64(m.ChunkSize)
	}
	return rest
}

// checkParams validates everything except the per-chunk hashes.
func (m *Manifest) checkParams() error {
	switch {
	case m.Version != Version:
		return fmt.Errorf("%w: unsupported version %d", ErrManifest, m.Version)
	case !validFileID(m.FileID):
		return fmt.Errorf("%w: bad file id", ErrManifest)
	case m.Size < 0 || m.Size > MaxFileSize:
		return fmt.Errorf("%w: size out of range", ErrManifest)
	case m.ChunkSize < MinChunkSize || m.ChunkSize > MaxChunkSize:
		return fmt.Errorf("%w: chunk size out of range", ErrManifest)
	case m.Name == "" || len(m.Name) > MaxNameLen || !utf8.ValidString(m.Name):
		return fmt.Errorf("%w: bad name", ErrManifest)
	}
	return nil
}

// Validate checks the manifest is internally consistent.
func (m *Manifest) Validate() error {
	if err := m.checkParams(); err != nil {
		return err
	}
	if len(m.PlainSHA256) != 32 {
		return fmt.Errorf("%w: bad plaintext hash", ErrManifest)
	}
	if len(m.ChunkHashes) != ChunkCount(m.Size, m.ChunkSize) {
		return fmt.Errorf("%w: chunk count does not match size", ErrManifest)
	}
	for _, h := range m.ChunkHashes {
		if len(h) != 32 {
			return fmt.Errorf("%w: bad chunk hash", ErrManifest)
		}
	}
	return nil
}

// Validate checks the attachment, including the key length.
func (a *Attachment) Validate() error {
	if len(a.Key) != KeySize {
		return fmt.Errorf("%w: bad key length", ErrManifest)
	}
	return a.Manifest.Validate()
}

func validFileID(id string) bool {
	if len(id) != 32 {
		return false
	}
	if _, err := hex.DecodeString(id); err != nil {
		return false
	}
	return id == strings.ToLower(id)
}

var windowsReserved = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// SanitizeName turns an untrusted, sender-chosen file name into a safe local
// base name: no directories, no control characters, no characters illegal on
// Windows, no reserved device names, at most MaxNameLen bytes.
func SanitizeName(name string) string {
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r == utf8.RuneError, unicode.IsControl(r):
			continue
		case strings.ContainsRune(`<>:"|?*`, r):
			b.WriteRune('_')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), " .")
	if out == "" {
		return "file"
	}
	if len(out) > MaxNameLen {
		cut := MaxNameLen
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut]
	}
	base := out
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	if windowsReserved[strings.ToUpper(base)] {
		out = "_" + out
	}
	return out
}
