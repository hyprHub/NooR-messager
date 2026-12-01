package storage

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Errors map to HTTP statuses in http.go.
var (
	ErrBadID       = errors.New("storage: invalid file id")
	ErrBadRequest  = errors.New("storage: bad request")
	ErrNotFound    = errors.New("storage: not found")
	ErrForbidden   = errors.New("storage: not the owner of this blob")
	ErrConflict    = errors.New("storage: blob already exists with different content")
	ErrComplete    = errors.New("storage: blob is already complete")
	ErrNotComplete = errors.New("storage: blob is not complete")
	ErrQuota       = errors.New("storage: quota exceeded")
	ErrHash        = errors.New("storage: chunk does not match declared hash")
)

var idRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

func validID(id string) bool { return idRE.MatchString(id) }

// Config bounds what a node accepts.
type Config struct {
	Root         string
	MaxBlobSize  int64 // total ciphertext bytes per blob
	MaxChunkSize int64 // ciphertext bytes per chunk
	MaxChunks    int
	MaxTotal     int64 // all blobs together; 0 = unlimited
}

// DefaultConfig matches the limits of package transfer (4 GiB files, 64 KiB to
// 8 MiB chunks) plus AEAD overhead.
func DefaultConfig(root string) Config {
	return Config{
		Root:         root,
		MaxBlobSize:  4<<30 + 64<<20,
		MaxChunkSize: 8<<20 + 1<<10,
		MaxChunks:    (4<<30)/(64<<10) + 1,
	}
}

type meta struct {
	FileID   string    `json:"file_id"`
	Owner    string    `json:"owner"`
	Hashes   [][]byte  `json:"hashes"`
	Sizes    []int64   `json:"sizes"`
	Total    int64     `json:"total"`
	Created  time.Time `json:"created"`
	Complete bool      `json:"complete"`
}

const metaCacheMax = 256

// Store is a directory of blobs: root/<id>/meta.json and root/<id>/chunks/NNNNNNNN.
type Store struct {
	cfg  Config
	mu   sync.Mutex // guards used, cache, and meta/lifecycle changes
	used int64
	meta map[string]*meta
}

// Open prepares the root directory and recomputes space in use.
func Open(cfg Config) (*Store, error) {
	if cfg.Root == "" || cfg.MaxBlobSize <= 0 || cfg.MaxChunkSize <= 0 || cfg.MaxChunks <= 0 {
		return nil, errors.New("storage: invalid config")
	}
	if err := os.MkdirAll(cfg.Root, 0o700); err != nil {
		return nil, err
	}
	s := &Store{cfg: cfg, meta: map[string]*meta{}}
	entries, err := os.ReadDir(cfg.Root)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() || !validID(e.Name()) {
			continue
		}
		if m, err := s.readMeta(e.Name()); err == nil {
			s.used += m.Total
		}
	}
	return s, nil
}

func (s *Store) dir(id string) string { return filepath.Join(s.cfg.Root, id) }

func (s *Store) chunkPath(id string, i int) string {
	return filepath.Join(s.dir(id), "chunks", fmt.Sprintf("%08d", i))
}

func (s *Store) readMeta(id string) (*meta, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir(id), "meta.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var m meta
	if err := json.Unmarshal(raw, &m); err != nil || m.FileID != id || len(m.Hashes) != len(m.Sizes) {
		return nil, fmt.Errorf("storage: corrupt metadata for %s", id)
	}
	return &m, nil
}

func atomicWrite(path string, data []byte) error {
	tmp := path + ".tmp-" + randHex(6)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// get returns cached metadata. Callers must not mutate the result except
// through methods holding s.mu.
func (s *Store) get(id string) (*meta, error) {
	if !validID(id) {
		return nil, ErrBadID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getLocked(id)
}

func (s *Store) getLocked(id string) (*meta, error) {
	if m, ok := s.meta[id]; ok {
		return m, nil
	}
	m, err := s.readMeta(id)
	if err != nil {
		return nil, err
	}
	if len(s.meta) >= metaCacheMax {
		for k := range s.meta {
			delete(s.meta, k)
			break
		}
	}
	s.meta[id] = m
	return m, nil
}

// Status is the public view of a blob.
type Status struct {
	Chunks   int   `json:"chunks"`
	Have     []int `json:"have"`
	Complete bool  `json:"complete"`
}

// Init registers a blob, or idempotently re-registers it (same owner and
// declared hashes) so an interrupted upload can resume.
func (s *Store) Init(id, owner string, hashes [][]byte, sizes []int64) (Status, error) {
	if !validID(id) {
		return Status{}, ErrBadID
	}
	n := len(hashes)
	if n == 0 || n != len(sizes) || n > s.cfg.MaxChunks {
		return Status{}, fmt.Errorf("%w: bad chunk count", ErrBadRequest)
	}
	var total int64
	for i := range hashes {
		if len(hashes[i]) != sha256.Size {
			return Status{}, fmt.Errorf("%w: bad hash length", ErrBadRequest)
		}
		if sizes[i] < 1 || sizes[i] > s.cfg.MaxChunkSize {
			return Status{}, fmt.Errorf("%w: chunk size out of range", ErrBadRequest)
		}
		total += sizes[i]
	}
	if total > s.cfg.MaxBlobSize {
		return Status{}, ErrQuota
	}
	s.mu.Lock()
	if m, err := s.getLocked(id); err == nil {
		s.mu.Unlock()
		if m.Owner != owner {
			return Status{}, ErrForbidden
		}
		if !sameDecl(m, hashes, sizes) {
			return Status{}, ErrConflict
		}
		return s.Status(id)
	} else if !errors.Is(err, ErrNotFound) {
		s.mu.Unlock()
		return Status{}, err
	}
	defer s.mu.Unlock()
	if s.cfg.MaxTotal > 0 && s.used+total > s.cfg.MaxTotal {
		return Status{}, ErrQuota
	}
	if err := os.MkdirAll(filepath.Join(s.dir(id), "chunks"), 0o700); err != nil {
		return Status{}, err
	}
	m := &meta{FileID: id, Owner: owner, Hashes: hashes, Sizes: sizes, Total: total, Created: time.Now().UTC()}
	raw, err := json.Marshal(m)
	if err != nil {
		return Status{}, err
	}
	if err := atomicWrite(filepath.Join(s.dir(id), "meta.json"), raw); err != nil {
		os.RemoveAll(s.dir(id))
		return Status{}, err
	}
	s.used += total
	s.meta[id] = m
	return Status{Chunks: n, Have: []int{}}, nil
}

func sameDecl(m *meta, hashes [][]byte, sizes []int64) bool {
	if len(m.Hashes) != len(hashes) {
		return false
	}
	for i := range hashes {
		if !bytes.Equal(m.Hashes[i], hashes[i]) || m.Sizes[i] != sizes[i] {
			return false
		}
	}
	return true
}

// Status lists the chunks currently stored.
func (s *Store) Status(id string) (Status, error) {
	m, err := s.get(id)
	if err != nil {
		return Status{}, err
	}
	st := Status{Chunks: len(m.Hashes), Have: []int{}, Complete: m.Complete}
	entries, err := os.ReadDir(filepath.Join(s.dir(id), "chunks"))
	if err != nil {
		return Status{}, err
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			continue
		}
		i, err := strconv.Atoi(e.Name())
		if err != nil || i < 0 || i >= len(m.Hashes) {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Size() == m.Sizes[i] {
			st.Have = append(st.Have, i)
		}
	}
	return st, nil
}

// Owner authorisation helper.
func (s *Store) owned(id, owner string) (*meta, error) {
	m, err := s.get(id)
	if err != nil {
		return nil, err
	}
	if m.Owner != owner {
		return nil, ErrForbidden
	}
	return m, nil
}

// PutChunk stores chunk idx after checking length and SHA-256 against the
// values declared at Init. Re-sending a stored chunk is a harmless no-op.
func (s *Store) PutChunk(id, owner string, idx int, r io.Reader) error {
	m, err := s.owned(id, owner)
	if err != nil {
		return err
	}
	s.mu.Lock()
	complete := m.Complete
	s.mu.Unlock()
	if complete {
		return ErrComplete
	}
	if idx < 0 || idx >= len(m.Hashes) {
		return fmt.Errorf("%w: chunk index out of range", ErrBadRequest)
	}
	want := m.Sizes[idx]
	data, err := io.ReadAll(io.LimitReader(r, want+1))
	if err != nil {
		return err
	}
	if int64(len(data)) != want {
		return fmt.Errorf("%w: chunk must be exactly %d bytes", ErrBadRequest, want)
	}
	if sum := sha256.Sum256(data); !bytes.Equal(sum[:], m.Hashes[idx]) {
		return ErrHash
	}
	return atomicWrite(s.chunkPath(id, idx), data)
}

// Complete seals the blob once every chunk is present.
func (s *Store) Complete(id, owner string) error {
	if _, err := s.owned(id, owner); err != nil {
		return err
	}
	st, err := s.Status(id)
	if err != nil {
		return err
	}
	if st.Complete {
		return nil
	}
	if len(st.Have) != st.Chunks {
		return fmt.Errorf("%w: %d of %d chunks present", ErrNotComplete, len(st.Have), st.Chunks)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.getLocked(id)
	if err != nil {
		return err
	}
	upd := *m
	upd.Complete = true
	raw, err := json.Marshal(&upd)
	if err != nil {
		return err
	}
	if err := atomicWrite(filepath.Join(s.dir(id), "meta.json"), raw); err != nil {
		return err
	}
	s.meta[id] = &upd
	return nil
}

// OpenChunk opens chunk idx of a completed blob for reading.
func (s *Store) OpenChunk(id string, idx int) (*os.File, int64, error) {
	m, err := s.get(id)
	if err != nil {
		return nil, 0, err
	}
	s.mu.Lock()
	complete := m.Complete
	s.mu.Unlock()
	if !complete {
		return nil, 0, ErrNotComplete
	}
	if idx < 0 || idx >= len(m.Hashes) {
		return nil, 0, fmt.Errorf("%w: chunk index out of range", ErrBadRequest)
	}
	f, err := os.Open(s.chunkPath(id, idx))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}
	return f, m.Sizes[idx], nil
}

// Delete removes a blob and frees its quota.
func (s *Store) Delete(id, owner string) error {
	m, err := s.owned(id, owner)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.RemoveAll(s.dir(id)); err != nil {
		return err
	}
	delete(s.meta, id)
	s.used -= m.Total
	return nil
}

// Verify re-hashes every stored chunk (scrub). It returns the indexes that are
// missing or corrupt.
func (s *Store) Verify(id string) ([]int, error) {
	m, err := s.get(id)
	if err != nil {
		return nil, err
	}
	var bad []int
	for i := range m.Hashes {
		raw, err := os.ReadFile(s.chunkPath(id, i))
		if err != nil {
			bad = append(bad, i)
			continue
		}
		if sum := sha256.Sum256(raw); !bytes.Equal(sum[:], m.Hashes[i]) {
			bad = append(bad, i)
		}
	}
	return bad, nil
}

// Used reports reserved bytes.
func (s *Store) Used() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.used
}
