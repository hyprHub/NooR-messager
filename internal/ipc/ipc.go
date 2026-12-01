package ipc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"noor/internal/network"
	"noor/internal/node"
	"noor/internal/queue"
)

// Info is persisted to <dataDir>/ipc.info with mode 0600 so local TUI/CLI
// processes owned by the same user can authenticate to the background node.
type Info struct {
	Addr  string `json:"addr"`
	Token string `json:"token"`
	PID   int    `json:"pid"`
}

func InfoPath(dataDir string) string {
	return filepath.Join(dataDir, "ipc.info")
}

// Server exposes authenticated local HTTP+JSON endpoints over 127.0.0.1.
type Server struct {
	node     *node.Node
	token    string
	srv      *http.Server
	ln       net.Listener
	infoPath string
	onStop   func()
}

// StartServer binds an ephemeral loopback listener, writes ipc.info (0600), and serves requests.
func StartServer(n *node.Node, onStop func()) (*Server, error) {
	var tb [32]byte
	if _, err := rand.Read(tb[:]); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(tb[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("ipc listen: %w", err)
	}

	s := &Server{
		node:     n,
		token:    token,
		ln:       ln,
		infoPath: InfoPath(n.DataDir()),
		onStop:   onStop,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.auth(s.handleStatus))
	mux.HandleFunc("GET /v1/peers", s.auth(s.handlePeers))
	mux.HandleFunc("POST /v1/peers/connect", s.auth(s.handleConnectPeer))
	mux.HandleFunc("GET /v1/contacts", s.auth(s.handleListContacts))
	mux.HandleFunc("POST /v1/contacts", s.auth(s.handleAddContact))
	mux.HandleFunc("DELETE /v1/contacts", s.auth(s.handleDeleteContact))
	mux.HandleFunc("GET /v1/conversations", s.auth(s.handleListConversations))
	mux.HandleFunc("POST /v1/conversations", s.auth(s.handleCreateConversation))
	mux.HandleFunc("GET /v1/messages", s.auth(s.handleListMessages))
	mux.HandleFunc("POST /v1/messages/send", s.auth(s.handleSendMessage))
	mux.HandleFunc("POST /v1/messages/edit", s.auth(s.handleEditMessage))
	mux.HandleFunc("POST /v1/messages/delete", s.auth(s.handleDeleteMessage))
	mux.HandleFunc("POST /v1/messages/react", s.auth(s.handleReactMessage))
	mux.HandleFunc("GET /v1/messages/search", s.auth(s.handleSearchMessages))
	mux.HandleFunc("GET /v1/outbox", s.auth(s.handleOutbox))
	mux.HandleFunc("GET /v1/devices", s.auth(s.handleDevices))
	mux.HandleFunc("POST /v1/devices/rename", s.auth(s.handleRenameDevice))
	mux.HandleFunc("POST /v1/devices/revoke", s.auth(s.handleRevokeDevice))
	mux.HandleFunc("GET /v1/diagnostics", s.auth(s.handleDiagnostics))
	mux.HandleFunc("GET /v1/logs", s.auth(s.handleLogs))
	mux.HandleFunc("POST /v1/stop", s.auth(s.handleStop))

	s.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	infoBytes, err := json.Marshal(Info{
		Addr:  ln.Addr().String(),
		Token: token,
		PID:   os.Getpid(),
	})
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	if err := os.WriteFile(s.infoPath, infoBytes, 0600); err != nil {
		_ = ln.Close()
		return nil, err
	}

	go func() {
		_ = s.srv.Serve(ln)
	}()
	return s, nil
}

func (s *Server) Addr() string  { return s.ln.Addr().String() }
func (s *Server) Token() string { return s.token }

func (s *Server) Close() error {
	_ = os.Remove(s.infoPath)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.srv.Shutdown(ctx)
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hdr := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(hdr, prefix) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		got := hdr[len(prefix):]
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.node.Status(r.Context()))
}

func (s *Server) handlePeers(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.node.Peers())
}

func (s *Server) handleConnectPeer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Multiaddr string `json:"multiaddr"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	pid, err := s.node.ConnectPeer(r.Context(), req.Multiaddr)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"peer_id": pid})
}

func (s *Server) handleListContacts(w http.ResponseWriter, r *http.Request) {
	list, err := s.node.ListContacts(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleAddContact(w http.ResponseWriter, r *http.Request) {
	var req node.Contact
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.node.AddContact(r.Context(), req.NoorID, req.DisplayName, req.PeerID, req.SigningPub, req.ExchangePub); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleDeleteContact(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("noor_id")
	if err := s.node.DeleteContact(r.Context(), id); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleListConversations(w http.ResponseWriter, r *http.Request) {
	list, err := s.node.ListConversations(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleCreateConversation(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID      string   `json:"id"`
		Kind    string   `json:"kind"`
		Title   string   `json:"title"`
		Members []string `json:"members"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.node.CreateConversation(r.Context(), req.ID, req.Kind, req.Title, req.Members); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleListMessages(w http.ResponseWriter, r *http.Request) {
	convID := r.URL.Query().Get("conv")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	list, err := s.node.ListMessages(r.Context(), convID, limit, offset)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleSendMessage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ConversationID string `json:"conversation_id"`
		RecipientID    string `json:"recipient_id"`
		Body           string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := s.node.SendMessage(r.Context(), req.ConversationID, req.RecipientID, req.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message_id": id})
}

func (s *Server) handleEditMessage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ConversationID string `json:"conversation_id"`
		MessageID      string `json:"message_id"`
		Body           string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.node.EditMessage(r.Context(), req.ConversationID, req.MessageID, req.Body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleDeleteMessage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ConversationID string `json:"conversation_id"`
		MessageID      string `json:"message_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.node.DeleteMessage(r.Context(), req.ConversationID, req.MessageID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReactMessage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ConversationID string `json:"conversation_id"`
		MessageID      string `json:"message_id"`
		Emoji          string `json:"emoji"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.node.AddReaction(r.Context(), req.ConversationID, req.MessageID, req.Emoji); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleSearchMessages(w http.ResponseWriter, r *http.Request) {
	convID := r.URL.Query().Get("conv")
	q := r.URL.Query().Get("q")
	res, err := s.node.SearchMessages(r.Context(), convID, q, 50)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOutbox(w http.ResponseWriter, r *http.Request) {
	list, err := s.node.ListOutbox(r.Context(), 50)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	list, err := s.node.ListDevices(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleRenameDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.node.RenameLocalDevice(r.Context(), req.Name); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID string `json:"device_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.node.RevokeDeviceRecord(r.Context(), req.DeviceID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	rep, err := s.node.DiagnosticsReport(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(rep))
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	lines, err := s.node.ReadRecentLogs(100)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, lines)
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopping"})
	if s.onStop != nil {
		go s.onStop()
	}
}

// Client talks to a running background NOOR node via authenticated local IPC.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// DiscoverClient reads <dataDir>/ipc.info and verifies the node is reachable.
func DiscoverClient(dataDir string) (*Client, Info, error) {
	b, err := os.ReadFile(InfoPath(dataDir))
	if err != nil {
		return nil, Info{}, err
	}
	var info Info
	if err := json.Unmarshal(b, &info); err != nil {
		return nil, Info{}, err
	}
	if info.Addr == "" || info.Token == "" {
		return nil, Info{}, errors.New("invalid ipc.info")
	}
	c := &Client{
		base:  "http://" + info.Addr,
		token: info.Token,
		http:  &http.Client{Timeout: 5 * time.Second},
	}
	return c, info, nil
}

func (c *Client) do(ctx context.Context, method, path string, in any, out any) error {
	var bodyReader *bytes.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("ipc %s %s: status %d", method, path, resp.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (c *Client) Status(ctx context.Context) (node.StatusSnapshot, error) {
	var out node.StatusSnapshot
	err := c.do(ctx, "GET", "/v1/status", nil, &out)
	return out, err
}

func (c *Client) Peers(ctx context.Context) ([]network.PeerStats, error) {
	var out []network.PeerStats
	err := c.do(ctx, "GET", "/v1/peers", nil, &out)
	return out, err
}

func (c *Client) Outbox(ctx context.Context) ([]queue.OutboxItem, error) {
	var out []queue.OutboxItem
	err := c.do(ctx, "GET", "/v1/outbox", nil, &out)
	return out, err
}

func (c *Client) Stop(ctx context.Context) error {
	return c.do(ctx, "POST", "/v1/stop", nil, nil)
}
