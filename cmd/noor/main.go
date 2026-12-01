package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"noor/internal/config"
	"noor/internal/database"
	"noor/internal/logging"
	"noor/internal/server"
	"noor/internal/store"
	"noor/internal/terminal"
)

const version = "0.15.0"

func main() {
	// Subcommand: noor server
	if len(os.Args) > 1 && os.Args[1] == "server" {
		os.Args = append([]string{os.Args[0]}, os.Args[2:]...)
		runServer()
		return
	}

	// --- Client / TUI mode ---
	dataDir := flag.String("data-dir", "", "NOOR data directory (default: $XDG_DATA_HOME/noor or ~/.local/share/noor)")
	check := flag.Bool("check", false, "initialize/check the local encrypted vault, then exit")
	backup := flag.String("backup", "", "create a mode-0600 backup archive (contains the local key)")
	backupPass := flag.Bool("backup-pass", false, "prompt for passphrase and create a password-protected backup")
	restore := flag.String("restore", "", "restore a vault backup into the data directory")
	restorePass := flag.Bool("restore-pass", false, "prompt for passphrase to restore a protected backup")
	serverURL := flag.String("server", "", "NOOR Hub URL for -register/-login (https, or http on localhost)")
	username := flag.String("username", "", "Hub username for -register/-login")
	register := flag.Bool("register", false, "register this device with the Hub, then exit")
	login := flag.Bool("login", false, "verify Hub login for this device, then exit")
	deviceName := flag.String("device-name", "", "device name shown in the device list (default: hostname)")
	showVersion := flag.Bool("version", false, "print version")
	flag.Parse()

	if *showVersion {
		fmt.Printf("NOOR %s\n", version)
		return
	}

	dir, err := resolveDataDir(*dataDir)
	if err != nil {
		fail(err)
	}

	if *backup != "" && *restore != "" {
		fail(fmt.Errorf("--backup and --restore cannot be used together"))
	}

	if *restore != "" {
		if *restorePass {
			pw, err := readPassword("Backup passphrase: ")
			if err != nil {
				fail(err)
			}
			if err := store.RestoreFromProtected(*restore, dir, pw); err != nil {
				fail(err)
			}
		} else {
			if err := store.RestoreFrom(*restore, dir); err != nil {
				fail(err)
			}
		}
		fmt.Printf("Backup restored into %s\n", dir)
		return
	}

	if *register || *login {
		if *register && *login {
			fail(fmt.Errorf("--register and --login cannot be used together"))
		}
		if err := hubAuth(dir, *serverURL, *username, *deviceName, *register); err != nil {
			fail(err)
		}
		return
	}

	if *check || *backup != "" {
		s, err := store.Open(dir)
		if err != nil {
			fail(err)
		}
		defer s.Close()
		if *backup != "" {
			if *backupPass {
				pw, err := readPassword("Backup passphrase: ")
				if err != nil {
					fail(err)
				}
				if err := s.BackupToProtected(*backup, pw); err != nil {
					fail(err)
				}
			} else {
				if err := s.BackupTo(*backup); err != nil {
					fail(err)
				}
			}
			fmt.Printf("Backup written to %s\n", *backup)
			return
		}
		// -check
		p, _ := s.Profile()
		fmt.Printf("Vault OK\n  Data dir : %s\n  NOOR ID  : %s\n  Name     : %s\n", dir, p.NoorID, p.Name)
		return
	}

	// Default: start TUI
	if err := terminal.RunWithDataDir(dir); err != nil {
		fail(err)
	}
}

// ---------- Server mode (noor server) ----------

func runServer() {
	cfgPath := envOr("NOOR_CONFIG", "configs/server.yaml")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	dbPath, err := config.ExpandPath(cfg.Database.Path)
	if err != nil {
		log.Fatal(err)
	}
	db, err := database.Open(dbPath, cfg.Database.MaxOpen, cfg.Database.MaxIdle)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	ctx := context.Background()
	if err = db.Migrate(ctx); err != nil {
		log.Fatal(err)
	}

	logger := logging.New(cfg.Log.Level, cfg.Log.Format, nil)

	keyPath := filepath.Join(filepath.Dir(dbPath), "storage_token.key")
	storageKey, err := loadOrCreateStorageKey(keyPath)
	if err != nil {
		log.Fatal(err)
	}
	pub := storageKey.Public().(ed25519.PublicKey)
	logger.Info("storage token key ready", "pubkey", hex.EncodeToString(pub), "path", keyPath)

	app := &server.Server{
		DB:              db,
		SessionTTL:      time.Duration(cfg.Security.SessionMinutes) * time.Minute,
		StorageTokenKey: storageKey,
		TokenTTL:        time.Hour,
	}

	addr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port)
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	done := make(chan os.Signal, 1)
	signal.Notify(done, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-done
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdown)
	}()

	logger.Info("NOOR server starting", "addr", addr, "tls", cfg.Server.TLS)
	if cfg.Server.TLS {
		err = httpServer.ListenAndServeTLS(cfg.Server.Cert, cfg.Server.Key)
	} else {
		logger.Warn("TLS is disabled; use only on trusted localhost/private network")
		err = httpServer.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

func loadOrCreateStorageKey(path string) (ed25519.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		if len(b) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(b), nil
		}
		return nil, fmt.Errorf("storage token key at %s has wrong length %d", path, len(b))
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, priv, 0600); err != nil {
		return nil, err
	}
	return priv, nil
}

// ---------- helpers ----------

func resolveDataDir(explicit string) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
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

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "NOOR:", err)
	os.Exit(1)
}
