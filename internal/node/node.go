package node

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"noor/internal/config"
	cryptobox "noor/internal/crypto"
	"noor/internal/database"
	"noor/internal/events"
	"noor/internal/identity"
	"noor/internal/logging"
	"noor/internal/network"
	"noor/internal/queue"
	"noor/internal/relay"
	"noor/internal/security"
	synceng "noor/internal/sync"
)

// StatusSnapshot summarizes the live node state for the Dashboard & CLI `noor status`.
type StatusSnapshot struct {
	NoorID         string   `json:"noor_id"`
	DeviceID       string   `json:"device_id"`
	DeviceName     string   `json:"device_name"`
	PeerID         string   `json:"peer_id"`
	ListenAddrs    []string `json:"listen_addrs"`
	Online         bool     `json:"online"`
	ConnectedPeers int      `json:"connected_peers"`
	OutboxQueued   int      `json:"outbox_queued"`
	RelayStored    int      `json:"relay_stored"`
	RelayBytes     int64    `json:"relay_bytes"`
	RelayMaxBytes  int64    `json:"relay_max_bytes"`
	Fingerprint    string   `json:"fingerprint"`
	Unlocked       bool     `json:"unlocked"`
	SecurityWarn   string   `json:"security_warn,omitempty"`
}

// Contact represents a known P2P peer contact.
type Contact struct {
	NoorID      string `json:"noor_id"`
	DisplayName string `json:"display_name"`
	PeerID      string `json:"peer_id"`
	SigningPub  []byte `json:"signing_pub"`
	ExchangePub []byte `json:"exchange_pub"`
	Verified    bool   `json:"verified"`
	Blocked     bool   `json:"blocked"`
}

// Conversation summarizes a direct or group conversation.
type Conversation struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Title     string `json:"title"`
	CreatedBy string `json:"created_by"`
	UpdatedAt int64  `json:"updated_at"`
}

// MessageView is a decrypted message ready for TUI display.
type MessageView struct {
	MessageID      string              `json:"message_id"`
	ConversationID string              `json:"conversation_id"`
	AuthorID       string              `json:"author_id"`
	DeviceID       string              `json:"device_id"`
	LamportTS      uint64              `json:"lamport_ts"`
	WallTS         int64               `json:"wall_ts"`
	Body           string              `json:"body"`
	Edited         bool                `json:"edited"`
	Deleted        bool                `json:"deleted"`
	Reactions      map[string][]string `json:"reactions"`
	DeliveryStatus string              `json:"delivery_status"`
	StatusReason   string              `json:"status_reason"`
}

// DeviceRecord represents an authorized or revoked device for this identity.
type DeviceRecord struct {
	DeviceID   string `json:"device_id"`
	NoorID     string `json:"noor_id"`
	DeviceName string `json:"device_name"`
	PeerID     string `json:"peer_id"`
	IsLocal    bool   `json:"is_local"`
	Revoked    bool   `json:"revoked"`
	CreatedAt  int64  `json:"created_at"`
}

// Node is the unified decentralized NOOR node.
type Node struct {
	dir     string
	cfg     *config.Config
	db      *database.DB
	log     *slog.Logger
	logFile *os.File
	net     *network.Host
	relay   *relay.Engine
	queue   *queue.Manager
	syncEng *synceng.Engine

	userID     string
	deviceID   string
	deviceName string
	userIDKeys *identity.Identity
	devKeys    *identity.Identity
	deviceCert *identity.DeviceCertificate
	masterKey  []byte
	unlocked   bool

	lamport   atomic.Uint64
	deviceSeq atomic.Uint64
	mu        sync.RWMutex
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

// Open initializes or opens a NOOR node in dataDir. If the keystore is passphrase-protected,
// pass the passphrase (or "" to check if locked).
func Open(ctx context.Context, dataDir string, cfg *config.Config, passphrase string) (*Node, error) {
	if dataDir == "" {
		var err error
		dataDir, err = config.DefaultDataDir()
		if err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	cfgPath := filepath.Join(dataDir, "config.yaml")
	if cfg == nil {
		var err error
		cfg, err = config.Load(cfgPath)
		if err != nil {
			return nil, err
		}
	}
	logPath := cfg.Log.File
	if logPath == "" {
		logPath = filepath.Join(dataDir, "logs", "noor.log")
	}
	logFile, log, err := logging.OpenFile(logPath, cfg.Log.Level, cfg.Log.Format, false)
	if err != nil {
		return nil, fmt.Errorf("open log: %w", err)
	}

	dbPath := cfg.Database.Path
	if dbPath == "" {
		dbPath = filepath.Join(dataDir, "noor.db")
	}
	db, err := database.Open(dbPath, cfg.Database.MaxOpen, cfg.Database.MaxIdle)
	if err != nil {
		_ = logFile.Close()
		return nil, err
	}
	if err := db.IntegrityCheck(ctx); err != nil {
		_ = db.Close()
		_ = logFile.Close()
		return nil, err
	}
	if err := db.Migrate(ctx); err != nil {
		_ = db.Close()
		_ = logFile.Close()
		return nil, err
	}

	n := &Node{
		dir:     dataDir,
		cfg:     cfg,
		db:      db,
		log:     log,
		logFile: logFile,
		relay:   relay.NewEngine(db, cfg.Relay),
		queue:   queue.NewManager(db, cfg.Queue),
	}

	if err := n.initOrLoadKeys(ctx, passphrase); err != nil {
		_ = db.Close()
		_ = logFile.Close()
		return nil, err
	}

	n.syncEng = synceng.NewEngine(db, n.masterKey)

	// Restore Lamport & DeviceSeq counters
	var maxLamport, maxSeq sql.NullInt64
	_ = db.QueryRowContext(ctx, `SELECT MAX(lamport_ts) FROM message_events`).Scan(&maxLamport)
	if maxLamport.Valid {
		n.lamport.Store(uint64(maxLamport.Int64))
	}
	_ = db.QueryRowContext(ctx, `SELECT MAX(device_seq) FROM message_events WHERE device_id = ?`, n.deviceID).Scan(&maxSeq)
	if maxSeq.Valid {
		n.deviceSeq.Store(uint64(maxSeq.Int64))
	}

	return n, nil
}

func (n *Node) initOrLoadKeys(ctx context.Context, passphrase string) error {
	ksPath := filepath.Join(n.dir, "keystore.json")
	wrapKeyPath := filepath.Join(n.dir, "wrap.key")
	var bundle *security.SecretBundle

	if _, err := os.Stat(ksPath); errors.Is(err, os.ErrNotExist) {
		// First-time setup: generate user + device identities
		userKeys, err := identity.Generate()
		if err != nil {
			return err
		}
		devKeys, err := identity.Generate()
		if err != nil {
			return err
		}
		masterKey := make([]byte, 32)
		if _, err := rand.Read(masterKey); err != nil {
			return err
		}
		bundle = &security.SecretBundle{
			UserSigningPrivate:   userKeys.SigningPrivate,
			UserExchangePrivate:  userKeys.ExchangePrivate.Bytes(),
			DeviceSigningPrivate: devKeys.SigningPrivate,
			DeviceExchangePriv:   devKeys.ExchangePrivate.Bytes(),
			LocalMasterKey:       masterKey,
		}
		if passphrase != "" {
			if err := security.SealWithPassphrase(ksPath, bundle, passphrase); err != nil {
				return err
			}
		} else {
			wrapKey := make([]byte, 32)
			if _, err := rand.Read(wrapKey); err != nil {
				return err
			}
			account := identity.DeriveNoorID(userKeys.SigningPublic)
			if n.cfg.Security.UseOSKeystore {
				if err := security.StorePlatformKey(account, wrapKey); err != nil {
					_ = os.WriteFile(wrapKeyPath, wrapKey, 0600)
				}
			} else {
				_ = os.WriteFile(wrapKeyPath, wrapKey, 0600)
			}
			if err := security.SealWithPlatformKey(ksPath, bundle, wrapKey); err != nil {
				return err
			}
		}
	} else {
		if passphrase != "" {
			var err error
			bundle, err = security.OpenWithPassphrase(ksPath, passphrase)
			if err != nil {
				return err
			}
		} else {
			// Try OS keystore or local wrap key
			raw, _ := os.ReadFile(ksPath)
			var vf security.EncryptedVaultFile
			if err := json.Unmarshal(raw, &vf); err != nil {
				return err
			}
			if vf.Protected {
				return security.ErrKeystoreLocked
			}
			var noorID string
			_ = n.db.QueryRowContext(ctx, `SELECT noor_id FROM identities LIMIT 1`).Scan(&noorID)
			var wrapKey []byte
			if n.cfg.Security.UseOSKeystore && noorID != "" {
				wrapKey, _ = security.LoadPlatformKey(noorID)
			}
			if len(wrapKey) != 32 {
				wrapKey, _ = os.ReadFile(wrapKeyPath)
			}
			if len(wrapKey) != 32 {
				return errors.New("platform keystore wrap key unavailable")
			}
			var err error
			bundle, err = security.OpenWithPlatformKey(ksPath, wrapKey)
			if err != nil {
				return err
			}
		}
	}

	userExchPriv, err := ecdh.X25519().NewPrivateKey(bundle.UserExchangePrivate)
	if err != nil {
		return err
	}
	devExchPriv, err := ecdh.X25519().NewPrivateKey(bundle.DeviceExchangePriv)
	if err != nil {
		return err
	}

	n.userIDKeys = &identity.Identity{
		SigningPrivate:  ed25519.PrivateKey(bundle.UserSigningPrivate),
		SigningPublic:   ed25519.PrivateKey(bundle.UserSigningPrivate).Public().(ed25519.PublicKey),
		ExchangePrivate: userExchPriv,
		ExchangePublic:  userExchPriv.PublicKey(),
	}
	n.devKeys = &identity.Identity{
		SigningPrivate:  ed25519.PrivateKey(bundle.DeviceSigningPrivate),
		SigningPublic:   ed25519.PrivateKey(bundle.DeviceSigningPrivate).Public().(ed25519.PublicKey),
		ExchangePrivate: devExchPriv,
		ExchangePublic:  devExchPriv.PublicKey(),
	}
	n.masterKey = append([]byte(nil), bundle.LocalMasterKey...)
	n.userID = identity.DeriveNoorID(n.userIDKeys.SigningPublic)
	n.deviceID = identity.DeriveDeviceID(n.devKeys.SigningPublic)
	n.deviceName, _ = os.Hostname()
	if n.deviceName == "" {
		n.deviceName = "noor-device"
	}

	cert, err := identity.AuthorizeDevice(
		n.userID, n.userIDKeys.SigningPrivate, n.userIDKeys.SigningPublic,
		n.devKeys.SigningPublic, n.devKeys.ExchangePublic.Bytes(), n.deviceName,
	)
	if err != nil {
		return err
	}
	n.deviceCert = cert
	n.unlocked = true

	now := time.Now().Unix()
	_, _ = n.db.ExecContext(ctx, `
		INSERT INTO identities (noor_id, display_name, signing_pub, exchange_pub, created_at)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT(noor_id) DO NOTHING`,
		n.userID, n.userID, n.userIDKeys.SigningPublic, n.userIDKeys.ExchangePublic.Bytes(), now)
	_, _ = n.db.ExecContext(ctx, `
		INSERT INTO p2p_devices (device_id, noor_id, device_name, signing_pub, exchange_pub, authorized_by, auth_signature, is_local, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?) ON CONFLICT(device_id) DO NOTHING`,
		n.deviceID, n.userID, n.deviceName, n.devKeys.SigningPublic, n.devKeys.ExchangePublic.Bytes(), n.userID, cert.Signature, now)
	return nil
}

// StartNetwork launches the libp2p P2P host and background retry/cleanup/relay loops.
func (n *Node) StartNetwork(ctx context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.net != nil {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	h, err := network.NewHost(runCtx, n.cfg, n.devKeys.SigningPrivate, n.log, n.handleFrame)
	if err != nil {
		cancel()
		return err
	}
	n.net = h
	n.cancel = cancel

	// Persist our peer ID
	_, _ = n.db.ExecContext(runCtx, `UPDATE identities SET peer_id = ? WHERE noor_id = ?`, h.ID().String(), n.userID)
	_, _ = n.db.ExecContext(runCtx, `UPDATE p2p_devices SET peer_id = ? WHERE device_id = ?`, h.ID().String(), n.deviceID)

	n.wg.Add(1)
	go n.backgroundLoop(runCtx)

	n.log.Info("NOOR P2P node started", "noor_id", n.userID, "device_id", n.deviceID, "peer_id", h.ID().String())
	return nil
}

func (n *Node) backgroundLoop(ctx context.Context) {
	defer n.wg.Done()
	retryTicker := time.NewTicker(3 * time.Second)
	cleanupTicker := time.NewTicker(time.Duration(n.cfg.Queue.CleanupIntervalSec) * time.Second)
	relayPollTicker := time.NewTicker(10 * time.Second)
	defer retryTicker.Stop()
	defer cleanupTicker.Stop()
	defer relayPollTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-retryTicker.C:
			n.FlushOutbox(ctx)
		case <-relayPollTicker.C:
			n.PollRelays(ctx)
		case <-cleanupTicker.C:
			_, _ = n.relay.CleanupExpired(ctx)
			_, _ = n.queue.ExpireDue(ctx)
		}
	}
}

// Status returns a live StatusSnapshot.
func (n *Node) Status(ctx context.Context) StatusSnapshot {
	n.mu.RLock()
	defer n.mu.RUnlock()
	st := StatusSnapshot{
		NoorID:      n.userID,
		DeviceID:    n.deviceID,
		DeviceName:  n.deviceName,
		Fingerprint: n.userIDKeys.Fingerprint(),
		Unlocked:    n.unlocked,
	}
	if n.net != nil {
		st.Online = true
		st.PeerID = n.net.ID().String()
		st.ListenAddrs = n.net.Addrs()
		st.ConnectedPeers = len(n.net.ConnectedPeers())
	}
	_ = n.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE status IN ('queued','relayed')`).Scan(&st.OutboxQueued)
	if rStats, err := n.relay.Stats(ctx); err == nil {
		st.RelayStored = rStats.StoredCount
		st.RelayBytes = rStats.TotalBytes
		st.RelayMaxBytes = rStats.MaxBytes
	}
	return st
}

// ConnectPeer dials a peer multiaddr directly.
func (n *Node) ConnectPeer(ctx context.Context, maddr string) (string, error) {
	if n.net == nil {
		return "", errors.New("network not started")
	}
	pid, err := n.net.ConnectAddr(ctx, maddr)
	if err != nil {
		return "", err
	}
	_, _ = n.db.ExecContext(ctx, `
		INSERT INTO peer_registry (peer_id, last_seen) VALUES (?, ?)
		ON CONFLICT(peer_id) DO UPDATE SET last_seen = excluded.last_seen`,
		pid.String(), time.Now().Unix())
	_, _ = n.db.ExecContext(ctx, `
		INSERT INTO peer_addresses (peer_id, multiaddr, source, last_success) VALUES (?, ?, 'manual', ?)
		ON CONFLICT(peer_id, multiaddr) DO UPDATE SET last_success = excluded.last_success`,
		pid.String(), maddr, time.Now().Unix())
	return pid.String(), nil
}

// AddContact saves or updates a peer contact.
func (n *Node) AddContact(ctx context.Context, noorID, displayName, peerID string, signPub, exchPub []byte) error {
	if noorID == "" || displayName == "" {
		return errors.New("noor_id and display_name are required")
	}
	now := time.Now().Unix()
	_, err := n.db.ExecContext(ctx, `
		INSERT INTO p2p_contacts (noor_id, display_name, signing_pub, exchange_pub, peer_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(noor_id) DO UPDATE SET
			display_name = excluded.display_name,
			signing_pub = COALESCE(excluded.signing_pub, p2p_contacts.signing_pub),
			exchange_pub = COALESCE(excluded.exchange_pub, p2p_contacts.exchange_pub),
			peer_id = CASE WHEN excluded.peer_id != '' THEN excluded.peer_id ELSE p2p_contacts.peer_id END,
			updated_at = excluded.updated_at`,
		noorID, displayName, signPub, exchPub, peerID, now, now)
	return err
}

// ListContacts returns all saved contacts.
func (n *Node) ListContacts(ctx context.Context) ([]Contact, error) {
	rows, err := n.db.QueryContext(ctx, `SELECT noor_id, display_name, peer_id, signing_pub, exchange_pub, verified, blocked FROM p2p_contacts ORDER BY display_name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Contact
	for rows.Next() {
		var c Contact
		var ver, blk int
		if err := rows.Scan(&c.NoorID, &c.DisplayName, &c.PeerID, &c.SigningPub, &c.ExchangePub, &ver, &blk); err != nil {
			return nil, err
		}
		c.Verified = ver == 1
		c.Blocked = blk == 1
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteContact removes a contact.
func (n *Node) DeleteContact(ctx context.Context, noorID string) error {
	_, err := n.db.ExecContext(ctx, `DELETE FROM p2p_contacts WHERE noor_id = ?`, noorID)
	return err
}

// CreateConversation creates or returns a direct/group conversation.
func (n *Node) CreateConversation(ctx context.Context, id, kind, title string, members []string) error {
	if id == "" {
		var err error
		id, err = events.NewID()
		if err != nil {
			return err
		}
	}
	now := time.Now().Unix()
	_, err := n.db.ExecContext(ctx, `
		INSERT INTO p2p_conversations (id, kind, title, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`,
		id, kind, title, n.userID, now, now)
	if err != nil {
		return err
	}
	for _, m := range members {
		_, _ = n.db.ExecContext(ctx, `
			INSERT INTO conversation_members (conversation_id, noor_id, role, added_at)
			VALUES (?, ?, 'member', ?) ON CONFLICT(conversation_id, noor_id) DO NOTHING`,
			id, m, now)
	}
	_, _ = n.db.ExecContext(ctx, `
		INSERT INTO conversation_members (conversation_id, noor_id, role, added_at)
		VALUES (?, ?, 'owner', ?) ON CONFLICT(conversation_id, noor_id) DO NOTHING`,
		id, n.userID, now)
	return nil
}

// ListConversations returns conversations ordered by most recently updated.
func (n *Node) ListConversations(ctx context.Context) ([]Conversation, error) {
	rows, err := n.db.QueryContext(ctx, `SELECT id, kind, title, created_by, updated_at FROM p2p_conversations ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Conversation
	for rows.Next() {
		var c Conversation
		if err := rows.Scan(&c.ID, &c.Kind, &c.Title, &c.CreatedBy, &c.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SendMessage executes the hybrid delivery pipeline:
// 1. Create signed event & persist locally ('queued').
// 2. Seal E2EE envelope for recipient.
// 3. Persist in local outbox.
// 4. Attempt direct P2P delivery; if offline/unreachable, forward to connected relay peers.
func (n *Node) SendMessage(ctx context.Context, convID, recipientNoorID, body string) (string, error) {
	if convID == "" || recipientNoorID == "" || body == "" {
		return "", errors.New("conversation, recipient, and body are required")
	}
	var exchPubBytes []byte
	var peerIDStr string
	err := n.db.QueryRowContext(ctx, `SELECT exchange_pub, peer_id FROM p2p_contacts WHERE noor_id = ?`, recipientNoorID).Scan(&exchPubBytes, &peerIDStr)
	if err != nil {
		return "", fmt.Errorf("lookup contact %s: %w", recipientNoorID, err)
	}
	if len(exchPubBytes) != 32 {
		return "", fmt.Errorf("contact %s has no X25519 exchange public key", recipientNoorID)
	}
	recExchPub, err := ecdh.X25519().NewPublicKey(exchPubBytes)
	if err != nil {
		return "", err
	}

	msgID, err := events.NewID()
	if err != nil {
		return "", err
	}
	lamport := n.lamport.Add(1)
	seq := n.deviceSeq.Add(1)
	now := time.Now()

	ev := &events.Event{
		EventID:         msgID,
		ConversationID:  convID,
		AuthorID:        n.userID,
		DeviceID:        n.deviceID,
		DeviceSeq:       seq,
		LamportTS:       lamport,
		WallTS:          now.Unix(),
		Type:            events.TypeMessageCreated,
		ProtocolVersion: events.ProtocolVersion,
	}
	if err := ev.Sign(n.devKeys.SigningPrivate); err != nil {
		return "", err
	}
	if _, err := n.syncEng.ApplyEvent(ctx, ev, []byte(body)); err != nil {
		return "", err
	}
	// Locally created message starts as 'queued' until ACKed by recipient
	_, _ = n.db.ExecContext(ctx, `UPDATE p2p_messages SET delivery_status = 'queued' WHERE message_id = ?`, msgID)

	wirePayload, err := json.Marshal(struct {
		Event *events.Event `json:"event"`
		Body  string        `json:"body"`
	}{Event: ev, Body: body})
	if err != nil {
		return "", err
	}

	env, err := events.SealEnvelope(
		msgID, n.userID, n.deviceID, recipientNoorID,
		n.devKeys.SigningPrivate, n.devKeys.SigningPublic, n.deviceCert,
		recExchPub, wirePayload, n.cfg.OutboxTTL(),
	)
	if err != nil {
		return "", err
	}
	envBytes, err := env.Marshal()
	if err != nil {
		return "", err
	}

	if err := n.queue.EnqueueOutbox(ctx, msgID, convID, recipientNoorID, "", envBytes); err != nil {
		return "", err
	}

	// Attempt immediate direct or relay delivery
	n.deliverOutboxItem(ctx, msgID, recipientNoorID, peerIDStr, envBytes)
	return msgID, nil
}

func (n *Node) deliverOutboxItem(ctx context.Context, msgID, recipientID, peerIDStr string, envBytes []byte) {
	if n.net == nil {
		return
	}
	// 1. Try direct P2P delivery if we know peerID
	if peerIDStr != "" {
		if pid, err := peer.Decode(peerIDStr); err == nil {
			resp, err := n.net.SendFrame(ctx, pid, network.Frame{Type: network.FrameEnvelope, Payload: envBytes}, true)
			if err == nil && resp != nil && resp.Type == network.FrameAck {
				var ack events.DeliveryAck
				if json.Unmarshal(resp.Payload, &ack) == nil && events.VerifyAck(&ack) == nil {
					_ = n.queue.UpdateStatus(ctx, msgID, "delivered", "")
					return
				}
			}
		}
	}

	// 2. Fallback to connected relay peers
	if n.cfg.Relay.EnableClient {
		peers := n.net.ConnectedPeers()
		relayed := false
		for _, pid := range peers {
			if peerIDStr != "" && pid.String() == peerIDStr {
				continue
			}
			resp, err := n.net.SendFrame(ctx, pid, network.Frame{Type: network.FrameRelayStore, Payload: envBytes}, true)
			if err == nil && resp != nil && resp.Type == network.FramePong {
				relayed = true
				break
			}
		}
		if relayed {
			_ = n.queue.UpdateStatus(ctx, msgID, "relayed", "stored on relay peer")
			return
		}
	}

	_ = n.queue.RecordRetryFailure(ctx, msgID, "recipient and relays unreachable")
}

// FlushOutbox retries due queued/relayed messages.
func (n *Node) FlushOutbox(ctx context.Context) {
	items, err := n.queue.DueForRetry(ctx, 25)
	if err != nil {
		return
	}
	for _, it := range items {
		var peerIDStr string
		_ = n.db.QueryRowContext(ctx, `SELECT peer_id FROM p2p_contacts WHERE noor_id = ?`, it.RecipientID).Scan(&peerIDStr)
		n.deliverOutboxItem(ctx, it.MessageID, it.RecipientID, peerIDStr, it.EnvelopeBytes)
	}
}

// PollRelays asks connected peers for any stored envelopes addressed to our NoorID.
func (n *Node) PollRelays(ctx context.Context) {
	if n.net == nil || !n.cfg.Relay.EnableClient {
		return
	}
	for _, pid := range n.net.ConnectedPeers() {
		resp, err := n.net.SendFrame(ctx, pid, network.Frame{Type: network.FrameRelayFetch, Payload: []byte(n.userID)}, true)
		if err != nil || resp == nil || resp.Type != network.FrameRelayBatch {
			continue
		}
		var batch [][]byte
		if json.Unmarshal(resp.Payload, &batch) != nil {
			continue
		}
		for _, raw := range batch {
			if err := n.processIncomingEnvelope(ctx, raw, pid); err == nil {
				// Acknowledge relay so it can delete the stored item
				if env, e := events.UnmarshalEnvelope(raw); e == nil {
					ackBytes, _ := json.Marshal(map[string]string{"message_id": env.MessageID, "routing_id": n.userID})
					_, _ = n.net.SendFrame(ctx, pid, network.Frame{Type: network.FrameAck, Payload: ackBytes}, false)
				}
			}
		}
	}
}

func (n *Node) handleFrame(ctx context.Context, from peer.ID, frame network.Frame) (*network.Frame, error) {
	switch frame.Type {
	case network.FramePing:
		return &network.Frame{Type: network.FramePong, Payload: []byte("pong")}, nil
	case network.FrameEnvelope:
		if err := n.processIncomingEnvelope(ctx, frame.Payload, from); err != nil {
			n.net.AdjustReputation(from, -5)
			return nil, err
		}
		env, _ := events.UnmarshalEnvelope(frame.Payload)
		ack, err := events.SignAck(env.MessageID, n.userID, n.deviceID, "delivered", n.devKeys.SigningPrivate, n.devKeys.SigningPublic)
		if err != nil {
			return nil, err
		}
		ackBytes, _ := json.Marshal(ack)
		return &network.Frame{Type: network.FrameAck, Payload: ackBytes}, nil
	case network.FrameRelayStore:
		if !n.cfg.Relay.EnableServer {
			return nil, errors.New("relay disabled")
		}
		if err := n.relay.Store(ctx, from.String(), frame.Payload); err != nil {
			return nil, err
		}
		return &network.Frame{Type: network.FramePong, Payload: []byte("stored")}, nil
	case network.FrameRelayFetch:
		if !n.cfg.Relay.EnableServer {
			return nil, errors.New("relay disabled")
		}
		routingID := string(frame.Payload)
		items, err := n.relay.FetchForRecipient(ctx, routingID, 50)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(items)
		return &network.Frame{Type: network.FrameRelayBatch, Payload: b}, nil
	case network.FrameAck:
		var m map[string]string
		if json.Unmarshal(frame.Payload, &m) == nil && m["message_id"] != "" && m["routing_id"] != "" {
			_ = n.relay.Acknowledge(ctx, m["message_id"], m["routing_id"])
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported frame type: %d", frame.Type)
	}
}

func (n *Node) processIncomingEnvelope(ctx context.Context, raw []byte, from peer.ID) error {
	env, err := events.UnmarshalEnvelope(raw)
	if err != nil {
		return err
	}
	if err := events.VerifyEnvelope(env, time.Now(), n.cfg.Relay.MaxHopCount); err != nil {
		return err
	}
	if env.RecipientRoutingID != n.userID && env.RecipientRoutingID != n.deviceID {
		return errors.New("envelope not addressed to this node")
	}
	seen, err := n.queue.CheckAndMarkInboxSeen(ctx, env.MessageID, env.SenderID, env.SenderDeviceID, 7*24*time.Hour)
	if err != nil {
		return err
	}
	if seen {
		return nil // idempotent duplicate protection
	}

	plain, err := events.OpenEnvelope(env, n.userIDKeys.ExchangePrivate, time.Now())
	if err != nil {
		// Also try device exchange private key
		plain, err = events.OpenEnvelope(env, n.devKeys.ExchangePrivate, time.Now())
		if err != nil {
			return fmt.Errorf("decrypt envelope: %w", err)
		}
	}

	var payload struct {
		Event *events.Event `json:"event"`
		Body  string        `json:"body"`
	}
	if err := json.Unmarshal(plain, &payload); err != nil || payload.Event == nil {
		return errors.New("malformed decrypted event payload")
	}
	if err := payload.Event.Verify(env.SenderSigningPub); err != nil {
		return fmt.Errorf("invalid inner event signature: %w", err)
	}

	// Update Lamport clock
	for {
		cur := n.lamport.Load()
		next := max(cur, payload.Event.LamportTS) + 1
		if n.lamport.CompareAndSwap(cur, next) {
			break
		}
	}

	// Remember sender peer_id if not yet known
	_, _ = n.db.ExecContext(ctx, `UPDATE p2p_contacts SET peer_id = ? WHERE noor_id = ? AND peer_id = ''`, from.String(), env.SenderID)

	_, err = n.syncEng.ApplyEvent(ctx, payload.Event, []byte(payload.Body))
	return err
}

// ListMessages returns decrypted messages in a conversation with pagination.
func (n *Node) ListMessages(ctx context.Context, convID string, limit, offset int) ([]MessageView, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := n.db.QueryContext(ctx, `
		SELECT message_id, conversation_id, author_id, device_id, lamport_ts, wall_ts, body_nonce, body_ciphertext, edited, deleted, reactions_json, delivery_status, status_reason
		FROM p2p_messages WHERE conversation_id = ?
		ORDER BY lamport_ts ASC, wall_ts ASC LIMIT ? OFFSET ?`,
		convID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MessageView
	for rows.Next() {
		var mv MessageView
		var nonce, ct []byte
		var ed, del int
		var reactJSON string
		if err := rows.Scan(&mv.MessageID, &mv.ConversationID, &mv.AuthorID, &mv.DeviceID, &mv.LamportTS, &mv.WallTS, &nonce, &ct, &ed, &del, &reactJSON, &mv.DeliveryStatus, &mv.StatusReason); err != nil {
			return nil, err
		}
		mv.Edited = ed == 1
		mv.Deleted = del == 1
		_ = json.Unmarshal([]byte(reactJSON), &mv.Reactions)
		plain, err := cryptobox.Decrypt(n.masterKey, nonce, ct, []byte(mv.MessageID))
		if err != nil {
			mv.Body = "[decryption error]"
		} else {
			mv.Body = string(plain)
		}
		out = append(out, mv)
	}
	return out, rows.Err()
}

// ListOutbox returns outbox items for diagnostics/TUI.
func (n *Node) ListOutbox(ctx context.Context, limit int) ([]queue.OutboxItem, error) {
	return n.queue.ListOutbox(ctx, limit)
}

// Peers returns connected peer stats.
func (n *Node) Peers() []network.PeerStats {
	if n.net == nil {
		return nil
	}
	return n.net.PeerList()
}

// ListDevices returns all device records for this node's identity.
func (n *Node) ListDevices(ctx context.Context) ([]DeviceRecord, error) {
	rows, err := n.db.QueryContext(ctx, `SELECT device_id, noor_id, device_name, peer_id, is_local, revoked, created_at FROM p2p_devices ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceRecord
	for rows.Next() {
		var d DeviceRecord
		var loc, rev int
		if err := rows.Scan(&d.DeviceID, &d.NoorID, &d.DeviceName, &d.PeerID, &loc, &rev, &d.CreatedAt); err != nil {
			return nil, err
		}
		d.IsLocal = loc == 1
		d.Revoked = rev == 1
		out = append(out, d)
	}
	return out, rows.Err()
}

// PublicIdentityBundle returns this node's NoorID, PeerID, SigningPub, and ExchangePub for sharing with contacts.
func (n *Node) PublicIdentityBundle() (noorID, peerID string, signPub, exchPub []byte) {
	if n.net != nil {
		peerID = n.net.ID().String()
	}
	return n.userID, peerID, n.userIDKeys.SigningPublic, n.userIDKeys.ExchangePublic.Bytes()
}

// Config returns the active node configuration.
func (n *Node) Config() *config.Config { return n.cfg }

// DataDir returns the node's data directory.
func (n *Node) DataDir() string { return n.dir }

// Close gracefully shuts down the network, background workers, database, and log file.
func (n *Node) Close() error {
	n.mu.Lock()
	cancel := n.cancel
	netHost := n.net
	n.net = nil
	n.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	n.wg.Wait()
	if netHost != nil {
		_ = netHost.Close()
	}
	if n.db != nil {
		_ = n.db.Close()
	}
	if n.logFile != nil {
		_ = n.logFile.Close()
	}
	return nil
}
