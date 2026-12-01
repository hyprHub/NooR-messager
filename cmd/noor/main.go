package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"noor/internal/store"
	"noor/internal/terminal"
)

const version = "0.12.0"

func main() {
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
		if *backup != "" {
			if *backupPass {
				pw, err := readPassword("Backup passphrase: ")
				if err != nil {
					_ = s.Close()
					fail(err)
				}
				if err := s.BackupToProtected(*backup, pw); err != nil {
					_ = s.Close()
					fail(err)
				}
			} else {
				if err := s.BackupTo(*backup); err != nil {
					_ = s.Close()
					fail(err)
				}
			}
			fmt.Printf("Backup created: %s\n", filepath.Clean(*backup))
		}
		p, err := s.Profile()
		if err != nil {
			_ = s.Close()
			fail(err)
		}
		if *check {
			fmt.Printf("NOOR vault: OK\nNOOR ID: %s\nFingerprint: %s\nData: %s\n", p.NoorID, s.Fingerprint(), s.Dir)
		}
		if err := s.Close(); err != nil {
			fail(err)
		}
		return
	}
	if err := terminal.RunWithDataDir(dir); err != nil {
		fail(err)
	}
}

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

func fail(err error) {
	fmt.Fprintln(os.Stderr, "NOOR:", err)
	os.Exit(1)
}
