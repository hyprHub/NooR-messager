package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	tea "github.com/charmbracelet/bubbletea"
	"golang.org/x/term"

	"noor/internal/config"
	"noor/internal/ipc"
	"noor/internal/node"
	"noor/internal/security"
	"noor/internal/service"
	"noor/internal/store"
	"noor/internal/tui"
)

const version = "1.0.0"

func main() {
	dataDirFlag := flag.String("data-dir", "", "NOOR data directory")
	daemonMode := flag.Bool("daemon", false, "run NOOR P2P background node")
	check := flag.Bool("check", false, "initialize/check the local encrypted node, then exit")
	backup := flag.String("backup", "", "create a vault backup archive")
	backupPass := flag.Bool("backup-pass", false, "encrypt backup with a passphrase")
	restore := flag.String("restore", "", "restore a vault backup into the data directory")
	restorePass := flag.Bool("restore-pass", false, "decrypt protected backup with a passphrase")
	showVersion := flag.Bool("version", false, "print version")
	flag.Parse()

	if *showVersion {
		fmt.Printf("NOOR %s\n", version)
		return
	}

	dir, err := resolveDataDir(*dataDirFlag)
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

	// Handle unified subcommands: install, uninstall, start, stop, restart, status, logs
	if flag.NArg() > 0 {
		sub := flag.Arg(0)
		exe, _ := os.Executable()
		switch sub {
		case "install":
			if err := service.Install(exe, dir); err != nil {
				fail(err)
			}
			fmt.Println("NOOR background service installed.")
			return
		case "uninstall":
			if err := service.Uninstall(dir); err != nil {
				fail(err)
			}
			fmt.Println("NOOR background service uninstalled.")
			return
		case "start":
			if err := service.Start(exe, dir); err != nil {
				fail(err)
			}
			fmt.Println("NOOR background node started.")
			return
		case "stop":
			if err := service.Stop(dir); err != nil {
				fail(err)
			}
			fmt.Println("NOOR background node stopped.")
			return
		case "restart":
			if err := service.Restart(exe, dir); err != nil {
				fail(err)
			}
			fmt.Println("NOOR background node restarted.")
			return
		case "status":
			st, err := service.Status(dir)
			if err != nil {
				fail(err)
			}
			fmt.Println("NOOR node:", st)
			return
		case "logs":
			lines, err := service.Logs(dir, 100)
			if err != nil {
				fail(err)
			}
			for _, l := range lines {
				fmt.Println(l)
			}
			return
		default:
			fail(fmt.Errorf("unknown subcommand %q (valid: install, uninstall, start, stop, restart, status, logs)", sub))
		}
	}

	ctx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	n, err := openNodeWithUnlock(ctx, dir)
	if err != nil {
		fail(err)
	}
	defer n.Close()

	if *backup != "" {
		var pw string
		if *backupPass {
			pw, err = readPassword("Backup passphrase: ")
			if err != nil {
				fail(err)
			}
		}
		if err := n.BackupVault(ctx, *backup, pw); err != nil {
			fail(err)
		}
		fmt.Printf("Backup created: %s\n", filepath.Clean(*backup))
		return
	}

	if *check {
		st := n.Status(ctx)
		fmt.Printf("NOOR node: OK\nNOOR ID: %s\nDevice ID: %s\nFingerprint: %s\nData: %s\n",
			st.NoorID, st.DeviceID, st.Fingerprint, dir)
		return
	}

	if err := n.StartNetwork(ctx); err != nil {
		fail(err)
	}

	if *daemonMode {
		ipcSrv, err := ipc.StartServer(n, stopSig)
		if err != nil {
			fail(err)
		}
		defer ipcSrv.Close()
		st := n.Status(ctx)
		fmt.Printf("NOOR daemon running (noor_id=%s, peer_id=%s, ipc=%s)\n", st.NoorID, st.PeerID, ipcSrv.Addr())
		<-ctx.Done()
		return
	}

	// Interactive TUI mode
	p := tea.NewProgram(tui.New(n, tui.ScreenDashboard), tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		fail(err)
	}
}

func openNodeWithUnlock(ctx context.Context, dir string) (*node.Node, error) {
	n, err := node.Open(ctx, dir, nil, "")
	if err == nil {
		return n, nil
	}
	if err == security.ErrKeystoreLocked {
		pw, pwErr := readPassword("Unlock NOOR keystore passphrase: ")
		if pwErr != nil {
			return nil, pwErr
		}
		return node.Open(ctx, dir, nil, pw)
	}
	return nil, err
}

func resolveDataDir(explicit string) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	return config.DefaultDataDir()
}

func readPassword(prompt string) (string, error) {
	fmt.Print(prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "NOOR:", err)
	os.Exit(1)
}
