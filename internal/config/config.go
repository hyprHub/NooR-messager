package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds all configuration for a unified NOOR P2P node and TUI client.
type Config struct {
	App      AppConfig      `yaml:"app"`
	Network  NetworkConfig  `yaml:"network"`
	Relay    RelayConfig    `yaml:"relay"`
	Queue    QueueConfig    `yaml:"queue"`
	Database DatabaseConfig `yaml:"database"`
	Log      LogConfig      `yaml:"log"`
	IPC      IPCConfig      `yaml:"ipc"`
	Security SecurityConfig `yaml:"security"`
}

type AppConfig struct {
	Name    string `yaml:"name"`
	Version string `yaml:"version"`
	DataDir string `yaml:"data_dir,omitempty"`
}

type NetworkConfig struct {
	ListenAddrs        []string `yaml:"listen_addrs"`
	BootstrapPeers     []string `yaml:"bootstrap_peers"`
	EnableMDNS         bool     `yaml:"enable_mdns"`
	EnableDHT          bool     `yaml:"enable_dht"`
	DHTServerMode      bool     `yaml:"dht_server_mode"`
	EnableAutoNAT      bool     `yaml:"enable_autonat"`
	EnableHolePunching bool     `yaml:"enable_hole_punching"`
	MaxPeers           int      `yaml:"max_peers"`
	DialTimeoutSec     int      `yaml:"dial_timeout_sec"`
	STUNServers        []string `yaml:"stun_servers"`
}

type RelayConfig struct {
	EnableServer    bool  `yaml:"enable_server"`
	EnableClient    bool  `yaml:"enable_client"`
	MaxTotalBytes   int64 `yaml:"max_total_bytes"`
	MaxPerPeerBytes int64 `yaml:"max_per_peer_bytes"`
	MaxMessageBytes int   `yaml:"max_message_bytes"`
	MaxHopCount     int   `yaml:"max_hop_count"`
	DefaultTTLHours int   `yaml:"default_ttl_hours"`
	RateLimitPerMin int   `yaml:"rate_limit_per_min"`
}

type QueueConfig struct {
	OutboxTTLHours     int `yaml:"outbox_ttl_hours"`
	MaxRetries         int `yaml:"max_retries"`
	BaseRetrySec       int `yaml:"base_retry_sec"`
	MaxRetrySec        int `yaml:"max_retry_sec"`
	CleanupIntervalSec int `yaml:"cleanup_interval_sec"`
}

type DatabaseConfig struct {
	Path    string `yaml:"path"`
	MaxOpen int    `yaml:"max_open_conn"`
	MaxIdle int    `yaml:"max_idle_conn"`
}

type LogConfig struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
	File   string `yaml:"file,omitempty"`
}

type IPCConfig struct {
	Address string `yaml:"address,omitempty"`
}

type SecurityConfig struct {
	AutoLockMinutes   int  `yaml:"auto_lock_minutes"`
	RequirePassphrase bool `yaml:"require_passphrase"`
	UseOSKeystore     bool `yaml:"use_os_keystore"`
}

// Defaults returns a production-ready default configuration for a NOOR node.
func Defaults() *Config {
	c := &Config{}
	c.App.Name = "NOOR"
	c.App.Version = "1.0.0"

	c.Network.ListenAddrs = []string{
		"/ip4/0.0.0.0/tcp/0",
		"/ip4/0.0.0.0/udp/0/quic-v1",
	}
	c.Network.BootstrapPeers = []string{}
	c.Network.EnableMDNS = true
	c.Network.EnableDHT = true
	c.Network.DHTServerMode = false
	c.Network.EnableAutoNAT = true
	c.Network.EnableHolePunching = true
	c.Network.MaxPeers = 64
	c.Network.DialTimeoutSec = 15
	c.Network.STUNServers = []string{"stun:stun.l.google.com:19302"}

	c.Relay.EnableServer = true
	c.Relay.EnableClient = true
	c.Relay.MaxTotalBytes = 64 * 1024 * 1024  // 64 MiB total relay storage cap
	c.Relay.MaxPerPeerBytes = 4 * 1024 * 1024 // 4 MiB per recipient/sender cap
	c.Relay.MaxMessageBytes = 512 * 1024      // 512 KiB max envelope
	c.Relay.MaxHopCount = 4
	c.Relay.DefaultTTLHours = 72
	c.Relay.RateLimitPerMin = 120

	c.Queue.OutboxTTLHours = 168 // 7 days
	c.Queue.MaxRetries = 20
	c.Queue.BaseRetrySec = 2
	c.Queue.MaxRetrySec = 300
	c.Queue.CleanupIntervalSec = 60

	c.Database.MaxOpen = 4
	c.Database.MaxIdle = 2

	c.Log.Level = "info"
	c.Log.Format = "text"

	c.Security.AutoLockMinutes = 30
	c.Security.RequirePassphrase = false
	c.Security.UseOSKeystore = true
	return c
}

// DefaultDataDir resolves the standard per-user NOOR data directory.
func DefaultDataDir() (string, error) {
	if env := os.Getenv("NOOR_DATA_DIR"); env != "" {
		return filepath.Abs(env)
	}
	if runtime.GOOS == "windows" {
		configDir, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(configDir, "NOOR"), nil
	}
	if x := os.Getenv("XDG_DATA_HOME"); x != "" {
		return filepath.Join(x, "noor"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "noor"), nil
}

// Load reads YAML configuration from path, applying defaults for missing fields.
func Load(path string) (*Config, error) {
	c := Defaults()
	if path == "" {
		return c, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return nil, fmt.Errorf("read config: %w", err)
	}
	if err := yaml.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// Save writes the configuration to path with restrictive permissions (0600).
func (c *Config) Save(path string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	b, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	return os.WriteFile(path, b, 0600)
}

// Validate checks bounds and normalizes defaults.
func (c *Config) Validate() error {
	if c.Network.MaxPeers < 1 {
		c.Network.MaxPeers = 64
	}
	if c.Network.MaxPeers > 1024 {
		return fmt.Errorf("network.max_peers must be <= 1024")
	}
	if c.Network.DialTimeoutSec < 1 {
		c.Network.DialTimeoutSec = 15
	}
	if c.Relay.MaxTotalBytes < 1024*1024 {
		c.Relay.MaxTotalBytes = 64 * 1024 * 1024
	}
	if c.Relay.MaxPerPeerBytes < 64*1024 {
		c.Relay.MaxPerPeerBytes = 4 * 1024 * 1024
	}
	if c.Relay.MaxMessageBytes < 1024 || c.Relay.MaxMessageBytes > 16*1024*1024 {
		return fmt.Errorf("relay.max_message_bytes must be between 1024 and 16 MiB")
	}
	if c.Relay.MaxHopCount < 1 || c.Relay.MaxHopCount > 16 {
		return fmt.Errorf("relay.max_hop_count must be between 1 and 16")
	}
	if c.Relay.DefaultTTLHours < 1 {
		c.Relay.DefaultTTLHours = 72
	}
	if c.Relay.RateLimitPerMin < 1 {
		c.Relay.RateLimitPerMin = 120
	}
	if c.Queue.OutboxTTLHours < 1 {
		c.Queue.OutboxTTLHours = 168
	}
	if c.Queue.MaxRetries < 1 {
		c.Queue.MaxRetries = 20
	}
	if c.Queue.BaseRetrySec < 1 {
		c.Queue.BaseRetrySec = 2
	}
	if c.Queue.MaxRetrySec < c.Queue.BaseRetrySec {
		c.Queue.MaxRetrySec = 300
	}
	if c.Queue.CleanupIntervalSec < 5 {
		c.Queue.CleanupIntervalSec = 60
	}
	if c.Database.MaxOpen < 1 {
		c.Database.MaxOpen = 4
	}
	if c.Database.MaxIdle < 0 {
		c.Database.MaxIdle = 0
	}
	if c.Security.AutoLockMinutes < 0 {
		c.Security.AutoLockMinutes = 30
	}
	return nil
}

// RelayTTL returns the configured relay expiration duration.
func (c *Config) RelayTTL() time.Duration {
	return time.Duration(c.Relay.DefaultTTLHours) * time.Hour
}

// OutboxTTL returns the configured outbox expiration duration.
func (c *Config) OutboxTTL() time.Duration {
	return time.Duration(c.Queue.OutboxTTLHours) * time.Hour
}

// ExpandPath expands a leading ~/ to the user's home directory.
func ExpandPath(p string) (string, error) {
	if p == "" || p[0] != '~' {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if p == "~" {
		return home, nil
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}
