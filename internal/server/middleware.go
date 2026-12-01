package server

import (
	"crypto/sha256"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string][]time.Time
}

func newLimiter(limit int, window time.Duration) *limiter {
	return &limiter{limit: limit, window: window, hits: map[string][]time.Time{}}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	kept := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if now.Sub(t) < l.window {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.limit {
		l.hits[key] = kept
		return false
	}
	l.hits[key] = append(kept, now)
	if len(l.hits) > 10000 { // bound memory under address-spray attacks
		for k, v := range l.hits {
			if len(v) == 0 || now.Sub(v[len(v)-1]) >= l.window {
				delete(l.hits, k)
			}
		}
	}
	return true
}

func (s *Server) limited(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		if !s.limiter.allow(host) {
			w.Header().Set("Retry-After", "60")
			writeErr(w, 429, "too many attempts; try again later")
			return
		}
		next(w, r)
	}
}

type replayCache struct {
	mu   sync.Mutex
	seen map[[32]byte]time.Time
}

func newReplayCache() *replayCache { return &replayCache{seen: map[[32]byte]time.Time{}} }

// first reports whether sig has not been seen within ttl, and records it.
func (c *replayCache) first(sig []byte, ttl time.Duration) bool {
	k := sha256.Sum256(sig)
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, exp := range c.seen {
		if now.After(exp) {
			delete(c.seen, key)
		}
	}
	if _, dup := c.seen[k]; dup {
		return false
	}
	c.seen[k] = now.Add(ttl)
	return true
}

type principal struct {
	SessionID, UserID, DeviceID int64
	NoorID, Username, Display   string
	Role                        string
	Approved                    bool
}

func (s *Server) authed(next func(http.ResponseWriter, *http.Request, principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		tok, ok := strings.CutPrefix(h, "Bearer ")
		if !ok || len(tok) != 64 {
			writeErr(w, 401, "missing or invalid token")
			return
		}
		sum := sha256.Sum256([]byte(tok))
		var p principal
		var expires string
		var disabled, revoked, approved int
		err := s.DB.QueryRowContext(r.Context(), `SELECT s.id,s.user_id,COALESCE(s.device_id,0),s.expires_at,
 COALESCE(u.noor_id,''),u.username,u.display_name,u.role,u.disabled,COALESCE(d.revoked,0),COALESCE(d.approved,1)
 FROM sessions s JOIN users u ON u.id=s.user_id LEFT JOIN devices d ON d.id=s.device_id
 WHERE s.token_hash=?`, sum[:]).Scan(&p.SessionID, &p.UserID, &p.DeviceID, &expires, &p.NoorID, &p.Username, &p.Display, &p.Role, &disabled, &revoked, &approved)
		if err != nil || disabled != 0 || revoked != 0 {
			writeErr(w, 401, "missing or invalid token")
			return
		}
		exp, err := time.Parse(time.RFC3339, expires)
		if err != nil || time.Now().After(exp) {
			_, _ = s.DB.ExecContext(r.Context(), "DELETE FROM sessions WHERE id=?", p.SessionID)
			writeErr(w, 401, "session expired")
			return
		}
		p.Approved = approved != 0
		if !p.Approved {
			switch r.URL.Path {
			case "/v1/me", "/v1/logout", "/v1/devices":
			default:
				writeErr(w, 403, "device is not approved yet; approve it from an existing device")
				return
			}
		}
		_, _ = s.DB.ExecContext(r.Context(), "UPDATE devices SET last_seen_at=? WHERE id=?", nowUTC(), p.DeviceID)
		next(w, r, p)
	}
}

func (s *Server) me(w http.ResponseWriter, r *http.Request, p principal) {
	writeJSON(w, 200, map[string]any{"ok": true, "noor_id": p.NoorID, "username": p.Username, "display_name": p.Display, "device_id": p.DeviceID, "role": p.Role})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, p principal) {
	if _, err := s.DB.ExecContext(r.Context(), "DELETE FROM sessions WHERE id=?", p.SessionID); err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, response{OK: true})
}

func (s *Server) devices(w http.ResponseWriter, r *http.Request, p principal) {
	rows, err := s.DB.QueryContext(r.Context(), "SELECT id,device_name,signing_public_key,revoked,created_at,COALESCE(last_seen_at,''),COALESCE(approved,1) FROM devices WHERE user_id=? ORDER BY id", p.UserID)
	if err != nil {
		writeErr(w, 500, "internal error")
		return
	}
	defer rows.Close()
	type dev struct {
		ID          int64  `json:"id"`
		Name        string `json:"name"`
		Fingerprint string `json:"fingerprint"`
		Revoked     bool   `json:"revoked"`
		Created     string `json:"created_at"`
		LastSeen    string `json:"last_seen_at"`
		Current     bool   `json:"current"`
		Approved    bool   `json:"approved"`
	}
	out := []dev{}
	for rows.Next() {
		var d dev
		var key []byte
		var rev, appr int
		if err = rows.Scan(&d.ID, &d.Name, &key, &rev, &d.Created, &d.LastSeen, &appr); err != nil {
			writeErr(w, 500, "internal error")
			return
		}
		sum := sha256.Sum256(key)
		d.Fingerprint = hexStr(sum[:])
		d.Revoked, d.Current, d.Approved = rev != 0, d.ID == p.DeviceID, appr != 0
		out = append(out, d)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "devices": out})
}

func hexStr(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2], out[i*2+1] = digits[v>>4], digits[v&15]
	}
	return string(out)
}
