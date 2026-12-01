package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"noor/internal/config"
	"noor/internal/database"
	"noor/internal/logging"
	"noor/internal/server"
)

func main() {
	cfg, err := config.Load(envOr("NOOR_CONFIG", "configs/server.yaml"))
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

	// Phase 8: Hub Ed25519 key for signing Storage capability tokens.
	// Persisted next to the database; generated on first run.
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
	httpServer := &http.Server{Addr: addr, Handler: app.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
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

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
