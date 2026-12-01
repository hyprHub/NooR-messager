//go:build linux

package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func unitPath() (string, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cfgDir, "systemd", "user", "noor.service"), nil
}

// Install installs a systemd user unit (no root required).
func Install(exePath, dataDir string) error {
	up, err := unitPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(up), 0755); err != nil {
		return err
	}
	unit := fmt.Sprintf(`[Unit]
Description=NOOR Decentralized P2P Encrypted Messenger Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%q --daemon --data-dir %q
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
`, exePath, dataDir)

	if err := os.WriteFile(up, []byte(unit), 0644); err != nil {
		return err
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
		_ = exec.Command("systemctl", "--user", "enable", "noor.service").Run()
	}
	return nil
}

// Uninstall disables and removes the systemd user unit.
func Uninstall(dataDir string) error {
	_ = Stop(dataDir)
	if _, err := exec.LookPath("systemctl"); err == nil {
		_ = exec.Command("systemctl", "--user", "disable", "--now", "noor.service").Run()
	}
	up, err := unitPath()
	if err != nil {
		return err
	}
	if err := os.Remove(up); err != nil && !os.IsNotExist(err) {
		return err
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	}
	return nil
}

// Start starts the background NOOR node via systemd --user if installed, or detached process fallback.
func Start(exePath, dataDir string) error {
	if _, err := exec.LookPath("systemctl"); err == nil {
		up, _ := unitPath()
		if _, statErr := os.Stat(up); statErr == nil {
			if out, err := exec.Command("systemctl", "--user", "start", "noor.service").CombinedOutput(); err == nil {
				return nil
			} else {
				_ = strings.TrimSpace(string(out))
			}
		}
	}
	cmd := exec.Command(exePath, "--daemon", "--data-dir", dataDir)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Start()
}

// Restart stops and restarts the background node.
func Restart(exePath, dataDir string) error {
	_ = Stop(dataDir)
	return Start(exePath, dataDir)
}
