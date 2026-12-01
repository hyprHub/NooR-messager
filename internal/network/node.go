package network

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/discovery/mdns"
	drouting "github.com/libp2p/go-libp2p/p2p/discovery/routing"
	dutil "github.com/libp2p/go-libp2p/p2p/discovery/util"
	"github.com/libp2p/go-libp2p/p2p/net/connmgr"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"github.com/multiformats/go-multiaddr"

	"noor/internal/config"
)

// FrameHandler processes an incoming authenticated peer frame and optionally returns a response frame.
type FrameHandler func(ctx context.Context, from peer.ID, frame Frame) (*Frame, error)

// PeerStats summarizes a connected or known peer's state.
type PeerStats struct {
	PeerID     string   `json:"peer_id"`
	Connected  bool     `json:"connected"`
	Reputation int      `json:"reputation"`
	Blocked    bool     `json:"blocked"`
	Addrs      []string `json:"addrs"`
}

// Host wraps a libp2p host, Kademlia DHT, mDNS discovery, peer reputation, and stream dispatch.
type Host struct {
	host       host.Host
	dht        *dht.IpfsDHT
	mdnsSvc    mdns.Service
	cfg        *config.Config
	log        *slog.Logger
	handler    FrameHandler
	mu         sync.RWMutex
	reputation map[peer.ID]int
	blocked    map[peer.ID]bool
	cancel     context.CancelFunc
	wg         sync.WaitGroup
}

// NewHost initializes a libp2p P2P host using the device's Ed25519 private key.
func NewHost(ctx context.Context, cfg *config.Config, priv ed25519.PrivateKey, log *slog.Logger, handler FrameHandler) (*Host, error) {
	if cfg == nil {
		cfg = config.Defaults()
	}
	if log == nil {
		log = slog.Default()
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 private key")
	}
	libp2pPriv, err := crypto.UnmarshalEd25519PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("unmarshal libp2p key: %w", err)
	}

	cm, err := connmgr.NewConnManager(16, cfg.Network.MaxPeers, connmgr.WithGracePeriod(time.Minute))
	if err != nil {
		return nil, fmt.Errorf("connmgr: %w", err)
	}

	opts := []libp2p.Option{
		libp2p.Identity(libp2pPriv),
		libp2p.ListenAddrStrings(cfg.Network.ListenAddrs...),
		libp2p.Security(noise.ID, noise.New),
		libp2p.Security(libp2ptls.ID, libp2ptls.New),
		libp2p.DefaultTransports,
		libp2p.ConnectionManager(cm),
		libp2p.EnableRelay(),
	}
	if cfg.Network.EnableAutoNAT {
		opts = append(opts, libp2p.EnableNATService())
	}
	if cfg.Network.EnableHolePunching {
		opts = append(opts, libp2p.EnableHolePunching())
	}
	if cfg.Relay.EnableServer {
		opts = append(opts, libp2p.EnableRelayService())
	}

	h, err := libp2p.New(opts...)
	if err != nil {
		return nil, fmt.Errorf("create libp2p host: %w", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	nh := &Host{
		host:       h,
		cfg:        cfg,
		log:        log,
		handler:    handler,
		reputation: make(map[peer.ID]int),
		blocked:    make(map[peer.ID]bool),
		cancel:     cancel,
	}

	h.SetStreamHandler(ProtocolID, nh.handleStream)

	if cfg.Network.EnableMDNS {
		svc := mdns.NewMdnsService(h, MDNSServiceTag, nh)
		if err := svc.Start(); err != nil {
			log.Warn("mDNS start failed", "err", err)
		} else {
			nh.mdnsSvc = svc
		}
	}

	if cfg.Network.EnableDHT {
		mode := dht.ModeAuto
		if cfg.Network.DHTServerMode {
			mode = dht.ModeServer
		}
		kdht, err := dht.New(h, dht.Mode(mode))
		if err != nil {
			log.Warn("DHT init failed", "err", err)
		} else {
			nh.dht = kdht
			if err := kdht.Bootstrap(runCtx); err != nil {
				log.Warn("DHT bootstrap failed", "err", err)
			}
			nh.startDHTDiscovery(runCtx)
		}
	}

	if len(cfg.Network.BootstrapPeers) > 0 {
		nh.startBootstrapLoop(runCtx, cfg.Network.BootstrapPeers)
	}

	return nh, nil
}

// ID returns the host's libp2p peer ID.
func (nh *Host) ID() peer.ID {
	return nh.host.ID()
}

// Addrs returns the host's full multiaddrs including /p2p/<peerID>.
func (nh *Host) Addrs() []string {
	addrs := nh.host.Addrs()
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, fmt.Sprintf("%s/p2p/%s", a.String(), nh.host.ID().String()))
	}
	return out
}

// ConnectedPeers returns the currently connected peer IDs.
func (nh *Host) ConnectedPeers() []peer.ID {
	return nh.host.Network().Peers()
}

// PeerList returns known/connected peers with reputation and addresses.
func (nh *Host) PeerList() []PeerStats {
	nh.mu.RLock()
	defer nh.mu.RUnlock()
	seen := make(map[peer.ID]bool)
	var out []PeerStats
	for _, pid := range nh.host.Network().Peers() {
		seen[pid] = true
		var addrs []string
		for _, a := range nh.host.Peerstore().Addrs(pid) {
			addrs = append(addrs, a.String())
		}
		rep := 100
		if r, ok := nh.reputation[pid]; ok {
			rep = r
		}
		out = append(out, PeerStats{
			PeerID:     pid.String(),
			Connected:  true,
			Reputation: rep,
			Blocked:    nh.blocked[pid],
			Addrs:      addrs,
		})
	}
	return out
}

// ConnectAddr parses a multiaddr string and connects to the peer.
func (nh *Host) ConnectAddr(ctx context.Context, maddr string) (peer.ID, error) {
	ma, err := multiaddr.NewMultiaddr(maddr)
	if err != nil {
		return "", fmt.Errorf("invalid multiaddr: %w", err)
	}
	info, err := peer.AddrInfoFromP2pAddr(ma)
	if err != nil {
		return "", fmt.Errorf("parse peer addr: %w", err)
	}
	if info.ID == nh.host.ID() {
		return info.ID, nil
	}
	if nh.IsBlocked(info.ID) {
		return "", errors.New("peer is blocked")
	}
	dialCtx, cancel := context.WithTimeout(ctx, time.Duration(nh.cfg.Network.DialTimeoutSec)*time.Second)
	defer cancel()
	if err := nh.host.Connect(dialCtx, *info); err != nil {
		return "", err
	}
	return info.ID, nil
}

// SendFrame opens a stream to peerID, writes a frame, and reads an optional response frame.
func (nh *Host) SendFrame(ctx context.Context, pid peer.ID, frame Frame, expectReply bool) (*Frame, error) {
	if nh.IsBlocked(pid) {
		return nil, errors.New("peer is blocked")
	}
	sCtx, cancel := context.WithTimeout(ctx, time.Duration(nh.cfg.Network.DialTimeoutSec)*time.Second)
	defer cancel()

	s, err := nh.host.NewStream(sCtx, pid, ProtocolID)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(time.Duration(nh.cfg.Network.DialTimeoutSec) * time.Second))

	if err := WriteFrame(s, frame); err != nil {
		return nil, err
	}
	if !expectReply {
		return nil, nil
	}
	resp, err := ReadFrame(s, MaxFrameSize)
	if err != nil {
		return nil, err
	}
	return &resp, nil
}

// HandlePeerFound implements mdns.Notifee for local LAN peer discovery.
func (nh *Host) HandlePeerFound(pi peer.AddrInfo) {
	if pi.ID == nh.host.ID() || nh.IsBlocked(pi.ID) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := nh.host.Connect(ctx, pi); err != nil {
		nh.log.Debug("mDNS peer connect failed", "peer", pi.ID.String(), "err", err)
	} else {
		nh.log.Info("mDNS discovered peer", "peer", pi.ID.String())
	}
}

func (nh *Host) handleStream(s network.Stream) {
	defer s.Close()
	remote := s.Conn().RemotePeer()
	if nh.IsBlocked(remote) {
		_ = s.Reset()
		return
	}
	_ = s.SetDeadline(time.Now().Add(20 * time.Second))
	frame, err := ReadFrame(s, MaxFrameSize)
	if err != nil {
		nh.AdjustReputation(remote, -10)
		nh.log.Warn("invalid frame from peer", "peer", remote.String(), "err", err)
		return
	}
	if nh.handler == nil {
		return
	}
	resp, err := nh.handler(context.Background(), remote, frame)
	if err != nil {
		nh.log.Debug("frame handler error", "peer", remote.String(), "type", frame.Type, "err", err)
		return
	}
	if resp != nil {
		if err := WriteFrame(s, *resp); err != nil {
			nh.log.Debug("write response frame failed", "peer", remote.String(), "err", err)
		}
	}
}

// AdjustReputation modifies a peer's reputation score and auto-blocks if <= 0.
func (nh *Host) AdjustReputation(pid peer.ID, delta int) {
	nh.mu.Lock()
	defer nh.mu.Unlock()
	cur, ok := nh.reputation[pid]
	if !ok {
		cur = 100
	}
	cur += delta
	if cur > 200 {
		cur = 200
	}
	nh.reputation[pid] = cur
	if cur <= 0 {
		nh.blocked[pid] = true
		nh.log.Warn("peer auto-blocked due to low reputation", "peer", pid.String())
	}
}

// IsBlocked returns true if the peer is blocked.
func (nh *Host) IsBlocked(pid peer.ID) bool {
	nh.mu.RLock()
	defer nh.mu.RUnlock()
	return nh.blocked[pid]
}

func (nh *Host) startDHTDiscovery(ctx context.Context) {
	nh.wg.Add(1)
	go func() {
		defer nh.wg.Done()
		rd := drouting.NewRoutingDiscovery(nh.dht)
		dutil.Advertise(ctx, rd, RendezvousTag)
		ticker := time.NewTicker(45 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				findCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				peers, err := rd.FindPeers(findCtx, RendezvousTag)
				if err == nil {
					for p := range peers {
						if p.ID == nh.host.ID() || len(p.Addrs) == 0 || nh.IsBlocked(p.ID) {
							continue
						}
						if nh.host.Network().Connectedness(p.ID) != network.Connected {
							_ = nh.host.Connect(findCtx, p)
						}
					}
				}
				cancel()
			}
		}
	}()
}

func (nh *Host) startBootstrapLoop(ctx context.Context, addrs []string) {
	nh.wg.Add(1)
	go func() {
		defer nh.wg.Done()
		backoff := 2 * time.Second
		for {
			connectedAny := false
			for _, a := range addrs {
				if _, err := nh.ConnectAddr(ctx, a); err == nil {
					connectedAny = true
				}
			}
			if connectedAny {
				backoff = 30 * time.Second
			} else {
				backoff = min(backoff*2, 120*time.Second)
			}
			jitter := time.Duration(rand.Int63n(int64(backoff/4 + 1)))
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff + jitter):
			}
		}
	}()
}

// Close gracefully shuts down discovery, DHT, and the libp2p host.
func (nh *Host) Close() error {
	nh.cancel()
	nh.wg.Wait()
	if nh.mdnsSvc != nil {
		_ = nh.mdnsSvc.Close()
	}
	if nh.dht != nil {
		_ = nh.dht.Close()
	}
	return nh.host.Close()
}
