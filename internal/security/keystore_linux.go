//go:build linux

package security

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os/exec"
	"strings"
	"time"
)

// StorePlatformKey attempts to store the 32-byte keystore wrap key in the
// Linux Secret Service (gnome-keyring / KWallet via secret-tool). Returns an
// error when no Secret Service daemon is available (e.g. headless SSH), in
// which case the caller falls back to passphrase or restricted-mode keyfile.
func StorePlatformKey(account string, key []byte) error {
	if _, err := exec.LookPath("secret-tool"); err != nil {
		return errors.New("secret-tool not available")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "secret-tool", "store", "--label=NOOR Node Key", "application", "noor", "account", account)
	cmd.Stdin = strings.NewReader(hex.EncodeToString(key))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return errors.New("secret-tool store failed: " + strings.TrimSpace(stderr.String()))
	}
	return nil
}

// LoadPlatformKey retrieves the 32-byte wrap key from Linux Secret Service.
func LoadPlatformKey(account string) ([]byte, error) {
	if _, err := exec.LookPath("secret-tool"); err != nil {
		return nil, errors.New("secret-tool not available")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "secret-tool", "lookup", "application", "noor", "account", account)
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New("secret-tool lookup failed")
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(out)))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("invalid key in secret service")
	}
	return raw, nil
}
