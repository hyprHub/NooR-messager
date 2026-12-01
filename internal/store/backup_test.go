package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBackupRestoreRoundTrip(t *testing.T) {
	originalDir := filepath.Join(t.TempDir(), "original")
	s, err := Open(originalDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddContact("NOOR-RESTORE01", "Restore Contact"); err != nil {
		t.Fatal(err)
	}
	groupID, err := s.CreateGroup("Backup Test")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddMessage(groupID, "backup message"); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "source.txt")
	if err := os.WriteFile(file, []byte("backup file content"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportFile(file); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(t.TempDir(), "noor-backup.zip")
	if err := s.BackupTo(backupPath); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	restoredDir := filepath.Join(t.TempDir(), "restored")
	if err := RestoreFrom(backupPath, restoredDir); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(restoredDir)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	contacts, err := restored.Contacts()
	if err != nil || len(contacts) != 1 {
		t.Fatalf("contacts=%+v err=%v", contacts, err)
	}
	conversations, err := restored.Conversations("group")
	if err != nil || len(conversations) != 1 {
		t.Fatalf("conversations=%+v err=%v", conversations, err)
	}
	messages, err := restored.Messages(conversations[0].ID)
	if err != nil || len(messages) != 1 || messages[0].Body != "backup message" {
		t.Fatalf("messages=%+v err=%v", messages, err)
	}
	files, err := restored.Files()
	if err != nil || len(files) != 1 {
		t.Fatalf("files=%+v err=%v", files, err)
	}
	out := filepath.Join(t.TempDir(), "out.txt")
	if err := restored.ExportFile(files[0].ID, out); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(out)
	if err != nil || string(body) != "backup file content" {
		t.Fatalf("body=%q err=%v", body, err)
	}
}

func TestRestoreRefusesNonEmptyTarget(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "missing.zip")
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "keep.txt"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RestoreFrom(backup, target); err == nil {
		t.Fatal("expected restore to refuse non-empty target")
	}
}

func TestProtectedBackupRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	bak := filepath.Join(t.TempDir(), "vault.noorbak")
	pass := "correct-horse-battery-staple"
	if err := s.BackupToProtected(bak, pass); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	// wrong passphrase
	targetBad := filepath.Join(t.TempDir(), "restore-bad")
	if err := RestoreFromProtected(bak, targetBad, "wrong-password-xx"); err == nil {
		t.Fatal("expected wrong passphrase to fail")
	}

	target := filepath.Join(t.TempDir(), "restore-ok")
	if err := RestoreFromProtected(bak, target, pass); err != nil {
		t.Fatal(err)
	}
	// reopen
	s2, err := Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if s2.Fingerprint() == "" {
		t.Fatal("empty fingerprint after restore")
	}
}

func TestProtectedBackupShortPassphrase(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.BackupToProtected(filepath.Join(t.TempDir(), "x.noorbak"), "short"); err == nil {
		t.Fatal("expected short passphrase rejection")
	}
}
