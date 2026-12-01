package storage

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxInitBody = 8 << 20

// Server exposes a Store over HTTP. Every /v1 route needs a Hub-signed bearer
// token whose file ID matches the URL and whose scope permits the action.
type Server struct {
	Store  *Store
	HubKey ed25519.PublicKey
	Log    *slog.Logger
	Now    func() time.Time
	sem    chan struct{} // bounds concurrent chunk transfers
}

// NewServer builds a Server; maxChunkConns bounds concurrent chunk requests
// (excess requests get 503 and are retried by clients).
func NewServer(st *Store, hub ed25519.PublicKey, log *slog.Logger, maxChunkConns int) *Server {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if maxChunkConns <= 0 {
		maxChunkConns = 64
	}
	return &Server{Store: st, HubKey: hub, Log: log, Now: time.Now, sem: make(chan struct{}, maxChunkConns)}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"status": "ok", "service": "noor-storage"})
	})
	mux.HandleFunc("POST /v1/blobs/{id}", s.auth(ScopePut, s.initBlob))
	mux.HandleFunc("GET /v1/blobs/{id}", s.auth("", s.status))
	mux.HandleFunc("PUT /v1/blobs/{id}/chunks/{n}", s.auth(ScopePut, s.putChunk))
	mux.HandleFunc("GET /v1/blobs/{id}/chunks/{n}", s.auth(ScopeGet, s.getChunk))
	mux.HandleFunc("POST /v1/blobs/{id}/complete", s.auth(ScopePut, s.complete))
	mux.HandleFunc("DELETE /v1/blobs/{id}", s.auth(ScopePut, s.deleteBlob))
	return secure(mux)
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'")
		next.ServeHTTP(w, r)
	})
}

type handler func(w http.ResponseWriter, r *http.Request, c Claims, id string)

// auth verifies the bearer token. scope "" accepts either scope.
func (s *Server) auth(scope string, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			writeErr(w, 401, "missing bearer token")
			return
		}
		c, err := VerifyToken(s.HubKey, tok, s.Now())
		if err != nil {
			writeErr(w, 401, "invalid or expired token")
			return
		}
		id := r.PathValue("id")
		if !validID(id) {
			writeErr(w, 400, "invalid file id")
			return
		}
		if c.FileID != id || (scope != "" && c.Scope != scope) {
			writeErr(w, 403, "token does not permit this request")
			return
		}
		h(w, r, c, id)
	}
}

func (s *Server) initBlob(w http.ResponseWriter, r *http.Request, c Claims, id string) {
	var in struct {
		ChunkHashes [][]byte `json:"chunk_hashes"`
		ChunkSizes  []int64  `json:"chunk_sizes"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxInitBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, 400, "invalid JSON body")
		return
	}
	st, err := s.Store.Init(id, c.Subject, in.ChunkHashes, in.ChunkSizes)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, st)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request, c Claims, id string) {
	st, err := s.Store.Status(id)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, st)
}

func (s *Server) acquire(w http.ResponseWriter) bool {
	select {
	case s.sem <- struct{}{}:
		return true
	default:
		w.Header().Set("Retry-After", "1")
		writeErr(w, 503, "storage busy")
		return false
	}
}

func chunkIndex(w http.ResponseWriter, r *http.Request) (int, bool) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 0 {
		writeErr(w, 400, "invalid chunk index")
		return 0, false
	}
	return n, true
}

func (s *Server) putChunk(w http.ResponseWriter, r *http.Request, c Claims, id string) {
	n, ok := chunkIndex(w, r)
	if !ok || !s.acquire(w) {
		return
	}
	defer func() { <-s.sem }()
	body := http.MaxBytesReader(w, r.Body, s.Store.cfg.MaxChunkSize+1)
	if err := s.Store.PutChunk(id, c.Subject, n, body); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) getChunk(w http.ResponseWriter, r *http.Request, c Claims, id string) {
	n, ok := chunkIndex(w, r)
	if !ok || !s.acquire(w) {
		return
	}
	defer func() { <-s.sem }()
	f, size, err := s.Store.OpenChunk(id, n)
	if err != nil {
		s.fail(w, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	_, _ = io.Copy(w, f)
}

func (s *Server) complete(w http.ResponseWriter, r *http.Request, c Claims, id string) {
	if err := s.Store.Complete(id, c.Subject); err != nil {
		s.fail(w, err)
		return
	}
	s.Log.Info("blob complete", "file_id", id, "owner", c.Subject)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) deleteBlob(w http.ResponseWriter, r *http.Request, c Claims, id string) {
	if err := s.Store.Delete(id, c.Subject); err != nil {
		s.fail(w, err)
		return
	}
	s.Log.Info("blob deleted", "file_id", id, "owner", c.Subject)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &mbe):
		writeErr(w, 413, "request body too large")
	case errors.Is(err, ErrBadID), errors.Is(err, ErrBadRequest):
		writeErr(w, 400, err.Error())
	case errors.Is(err, ErrNotFound):
		writeErr(w, 404, "not found")
	case errors.Is(err, ErrForbidden):
		writeErr(w, 403, "forbidden")
	case errors.Is(err, ErrConflict), errors.Is(err, ErrComplete), errors.Is(err, ErrNotComplete):
		writeErr(w, 409, err.Error())
	case errors.Is(err, ErrQuota):
		writeErr(w, 507, "quota exceeded")
	case errors.Is(err, ErrHash):
		writeErr(w, 422, "chunk does not match declared hash")
	default:
		s.Log.Error("storage error", "error", err)
		writeErr(w, 500, "internal error")
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}
