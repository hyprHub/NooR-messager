//go:build windows

package service

import (
	"fmt"
	"os/exec"
)

const taskName = "NOORBackgroundNode"

// Install registers a per-user Windows Task Scheduler logon job (no admin required).
func Install(exePath, dataDir string) error {
	tr := fmt.Sprintf(`"%s" --daemon --data-dir "%s"`, exePath, dataDir)
	out, err := exec.Command("schtasks", "/Create", "/SC", "ONLOGON", "/TN", taskName, "/TR", tr, "/F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks create failed: %w (%s)", err, string(out))
	}
	return nil
}

// Uninstall stops the node and removes the per-user Windows scheduled task.
func Uninstall(dataDir string) error {
	_ = Stop(dataDir)
	out, err := exec.Command("schtasks", "/Delete", "/TN", taskName, "/F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks delete failed: %w (%s)", err, string(out))
	}
	return nil
}

// Start launches the background NOOR node detached on Windows.
func Start(exePath, dataDir string) error {
	cmd := exec.Command(exePath, "--daemon", "--data-dir", dataDir)
	return cmd.Start()
}

// Restart stops and restarts the background node.
func Restart(exePath, dataDir string) error {
	_ = Stop(dataDir)
	return Start(exePath, dataDir)
}
