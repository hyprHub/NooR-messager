package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
)

const (
	partSuffix  = ".noor-part"
	stateSuffix = ".noor-state"
	// persistEvery is how many completed chunks pass between state saves.
	persistEvery = 8
)

// partState records which chunks of a partial download are already on disk.
type partState struct {
	Version   int    `json:"v"`
	FileID    string `json:"file_id"`
	Size      int64  `json:"size"`
	ChunkSize int    `json:"chunk_size"`
	Done      []int  `json:"done"`
}

func loadState(path string, m *Manifest) []bool {
	done := make([]bool, len(m.ChunkHashes))
	raw, err := os.ReadFile(path)
	if err != nil {
		return done
	}
	var st partState
	if json.Unmarshal(raw, &st) != nil || st.Version != Version || st.FileID != m.FileID ||
		st.Size != m.Size || st.ChunkSize != m.ChunkSize {
		return done
	}
	for _, i := range st.Done {
		if i >= 0 && i < len(done) {
			done[i] = true
		}
	}
	return done
}

func writeState(path string, m *Manifest, done []bool) error {
	st := partState{Version: Version, FileID: m.FileID, Size: m.Size, ChunkSize: m.ChunkSize}
	for i, d := range done {
		if d {
			st.Done = append(st.Done, i)
		}
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Download fetches, verifies and decrypts the file into dst. Progress is kept
// in dst+".noor-part" and dst+".noor-state", so an interrupted download (error,
// cancellation or crash) resumes with only the missing chunks. dst appears only
// after every chunk and the whole-file SHA-256 verified; it must not exist yet.
func Download(ctx context.Context, f AEADFactory, t Target, a *Attachment, dst string, o Options) (err error) {
	o = o.withDefaults()
	if err := checkBase(t.BaseURL); err != nil {
		return err
	}
	if err := a.Validate(); err != nil {
		return err
	}
	m := &a.Manifest
	cc, err := newChunkCipher(f, a.Key, m)
	if err != nil {
		return err
	}
	if _, serr := os.Lstat(dst); serr == nil {
		return ErrExists
	}
	part, statePath := dst+partSuffix, dst+stateSuffix
	pf, err := os.OpenFile(part, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			pf.Close()
		}
	}()
	done := loadState(statePath, m)
	if fi, serr := pf.Stat(); serr != nil || fi.Size() != m.Size {
		done = make([]bool, len(m.ChunkHashes))
		if err := pf.Truncate(0); err != nil {
			return err
		}
		if err := pf.Truncate(m.Size); err != nil {
			return err
		}
	}
	tr := &tracker{cb: o.OnProgress}
	tr.p.TotalChunks = len(done)
	tr.p.TotalBytes = m.Size
	var todo []int
	for i, d := range done {
		if d {
			tr.p.Chunks++
			tr.p.Bytes += m.PlainLen(i)
		} else {
			todo = append(todo, i)
		}
	}
	if o.OnProgress != nil && len(todo) < len(done) {
		o.OnProgress(tr.p)
	}

	var mu sync.Mutex
	sinceSave := 0
	persist := func() error {
		if err := pf.Sync(); err != nil {
			return err
		}
		return writeState(statePath, m, done)
	}
	poolErr := runPool(ctx, o.Parallel, todo, func(ctx context.Context, i int) error {
		want := cc.cipherLen(i)
		ct, err := t.call(ctx, o, "GET", t.path(m.FileID, "/chunks/"+strconv.Itoa(i)), nil, want)
		if err != nil {
			return fmt.Errorf("chunk %d: %w", i, err)
		}
		if int64(len(ct)) != want {
			return fmt.Errorf("%w: chunk %d has wrong size", ErrIntegrity, i)
		}
		if sum := sha256.Sum256(ct); !bytes.Equal(sum[:], m.ChunkHashes[i]) {
			return fmt.Errorf("%w: chunk %d does not match manifest hash", ErrIntegrity, i)
		}
		plain, err := cc.open(i, ct)
		if err != nil {
			return err
		}
		if _, err := pf.WriteAt(plain, int64(i)*int64(m.ChunkSize)); err != nil {
			return err
		}
		mu.Lock()
		done[i] = true
		sinceSave++
		var perr error
		if sinceSave >= persistEvery {
			sinceSave = 0
			perr = persist()
		}
		mu.Unlock()
		if perr != nil {
			return perr
		}
		tr.add(int64(len(plain)))
		return nil
	})
	mu.Lock()
	perr := persist()
	mu.Unlock()
	if poolErr != nil {
		return poolErr
	}
	if perr != nil {
		return perr
	}

	// Whole-file verification before the file becomes visible.
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(pf, 0, m.Size)); err != nil {
		return err
	}
	if !bytes.Equal(h.Sum(nil), m.PlainSHA256) {
		pf.Close()
		closed = true
		os.Remove(part)
		os.Remove(statePath)
		return fmt.Errorf("%w: whole-file hash mismatch", ErrIntegrity)
	}
	if err := pf.Close(); err != nil {
		closed = true
		return err
	}
	closed = true
	if _, serr := os.Lstat(dst); serr == nil {
		return ErrExists
	}
	if err := os.Rename(part, dst); err != nil {
		return err
	}
	os.Remove(statePath)
	return nil
}
