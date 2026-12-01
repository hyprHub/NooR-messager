package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
)

type initRequest struct {
	ChunkHashes [][]byte `json:"chunk_hashes"`
	ChunkSizes  []int64  `json:"chunk_sizes"`
}

type statusResponse struct {
	Have     []int `json:"have"`
	Complete bool  `json:"complete"`
}

// Upload sends the encrypted chunks of src to the storage node. It is
// resumable: calling it again with the same attachment uploads only the chunks
// the node does not already hold. src must be unchanged since Prepare.
func Upload(ctx context.Context, f AEADFactory, t Target, a *Attachment, src io.ReaderAt, o Options) error {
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
	count := len(m.ChunkHashes)
	sizes := make([]int64, count)
	for i := range sizes {
		sizes[i] = cc.cipherLen(i)
	}
	body, err := json.Marshal(initRequest{ChunkHashes: m.ChunkHashes, ChunkSizes: sizes})
	if err != nil {
		return err
	}
	data, err := t.call(ctx, o, "POST", t.path(m.FileID, ""), body, 8<<20)
	if err != nil {
		return err
	}
	var st statusResponse
	if err := json.Unmarshal(data, &st); err != nil {
		return fmt.Errorf("transfer: bad init response: %w", err)
	}
	have := make(map[int]bool, len(st.Have))
	for _, i := range st.Have {
		if i >= 0 && i < count {
			have[i] = true
		}
	}
	tr := &tracker{cb: o.OnProgress}
	tr.p.TotalChunks = count
	tr.p.TotalBytes = m.Size
	var todo []int
	for i := 0; i < count; i++ {
		if have[i] || st.Complete {
			tr.p.Chunks++
			tr.p.Bytes += m.PlainLen(i)
			continue
		}
		todo = append(todo, i)
	}
	if o.OnProgress != nil && len(todo) < count {
		o.OnProgress(tr.p)
	}
	if st.Complete {
		return nil
	}
	buf := make(chan []byte, o.Parallel)
	for i := 0; i < o.Parallel; i++ {
		buf <- make([]byte, m.ChunkSize)
	}
	err = runPool(ctx, o.Parallel, todo, func(ctx context.Context, i int) error {
		b := <-buf
		defer func() { buf <- b }()
		n := m.PlainLen(i)
		plain := b[:n]
		if _, err := io.ReadFull(io.NewSectionReader(src, int64(i)*int64(m.ChunkSize), n), plain); err != nil {
			return fmt.Errorf("transfer: reading chunk %d: %w", i, err)
		}
		ct := cc.seal(i, plain)
		if sum := sha256.Sum256(ct); !bytes.Equal(sum[:], m.ChunkHashes[i]) {
			return ErrSourceChanged
		}
		if _, err := t.call(ctx, o, "PUT", t.path(m.FileID, "/chunks/"+strconv.Itoa(i)), ct, 1<<16); err != nil {
			return fmt.Errorf("chunk %d: %w", i, err)
		}
		tr.add(n)
		return nil
	})
	if err != nil {
		return err
	}
	_, err = t.call(ctx, o, "POST", t.path(m.FileID, "/complete"), nil, 1<<16)
	return err
}
