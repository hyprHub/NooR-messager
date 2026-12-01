// Command noor-storage runs a NOOR Storage node: encrypted chunk storage that
// trusts only capability tokens signed by the Hub.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"noor/internal/storage"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "noor-storage:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		listen   = flag.String("listen", "127.0.0.1:8444", "address to listen on")
		data     = flag.String("data", "./noor-storage-data", "directory for encrypted chunks")
		hubPub   = flag.String("hub-pub", "", "Hub Ed25519 public key, hex (or env NOOR_HUB_PUBKEY)")
		hubFile  = flag.String("hub-pub-file", "", "file containing the Hub public key in hex")
		certFile = flag.String("tls-cert", "", "TLS certificate (PEM)")
		keyFile  = flag.String("tls-key", "", "TLS private key (PEM)")
		maxTotal = flag.Int64("max-total-gb", 0, "total storage quota in GiB (0 = unlimited)")
		conns    = flag.Int("max-chunk-conns", 64, "max concurrent chunk transfers")
	)
	flag.Parse()

	pub, err := loadKey(*hubPub, *hubFile)
	if err != nil {
		return err
	}
	useTLS := *certFile != "" || *keyFile != ""
	if useTLS && (*certFile == "" || *keyFile == "") {
		return errors.New("--tls-cert and --tls-key must be given together")
	}
	if !useTLS && !loopback(*listen) {
		return fmt.Errorf("refusing to listen on %q without TLS: give --tls-cert/--tls-key, or bind to localhost", *listen)
	}
	cfg := storage.DefaultConfig(*data)
	cfg.MaxTotal = *maxTotal << 30
	st, err := storage.Open(cfg)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	srv := &http.Server{
		Addr:              *listen,
		Handler:           storage.NewServer(st, pub, log, *conns).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       60 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	log.Info("NOOR storage starting", "addr", *listen, "tls", useTLS, "data", *data)
	if useTLS {
		err = srv.ListenAndServeTLS(*certFile, *keyFile)
	} else {
		log.Warn("TLS is disabled; localhost only")
		err = srv.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func loadKey(hexKey, file string) (ed25519.PublicKey, error) {
	if hexKey == "" && file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		hexKey = string(raw)
	}
	if hexKey == "" {
		hexKey = os.Getenv("NOOR_HUB_PUBKEY")
	}
	b, err := hex.DecodeString(strings.TrimSpace(hexKey))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("a valid Hub public key (64 hex chars) is required: --hub-pub, --hub-pub-file or NOOR_HUB_PUBKEY")
	}
	return ed25519.PublicKey(b), nil
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
