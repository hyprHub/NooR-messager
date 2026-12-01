package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestContactsAndPrivateConversation(t *testing.T) {
	s := newTestStore(t)
	if err := s.AddContact("NOOR-ABC123", "Test User"); err != nil {
		t.Fatal(err)
	}
	id, err := s.CreatePrivate("NOOR-ABC123")
	if err != nil {
		t.Fatal(err)
	}
	id2, err := s.CreatePrivate("NOOR-ABC123")
	if err != nil {
		t.Fatal(err)
	}
	if id != id2 {
		t.Fatalf("expected existing private conversation %d, got %d", id, id2)
	}
	if err = s.AddMessage(id, "secret hello"); err != nil {
		t.Fatal(err)
	}
	msgs, err := s.Messages(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || msgs[0].Body != "secret hello" {
		t.Fatalf("unexpected messages: %+v", msgs)
	}
	var ciphertext string
	if err = s.DB.QueryRow("SELECT CAST(ciphertext AS TEXT) FROM messages WHERE id=1").Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ciphertext, "secret hello") {
		t.Fatal("message was stored as plaintext")
	}
}

func TestGroupAndFileVault(t *testing.T) {
	s := newTestStore(t)
	id, err := s.CreateGroup("Project Team")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.AddMessage(id, "group draft"); err != nil {
		t.Fatal(err)
	}
	msgs, err := s.Messages(id)
	if err != nil || len(msgs) != 1 || msgs[0].Body != "group draft" {
		t.Fatalf("messages=%+v err=%v", msgs, err)
	}
	original := filepath.Join(t.TempDir(), "report.txt")
	if err = os.WriteFile(original, []byte("confidential file"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = s.ImportFile(original); err != nil {
		t.Fatal(err)
	}
	files, err := s.Files()
	if err != nil || len(files) != 1 {
		t.Fatalf("files=%+v err=%v", files, err)
	}
	stored, err := os.ReadFile(filepath.Join(s.FilesDir, files[0].StoredName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), "confidential file") {
		t.Fatal("file was stored as plaintext")
	}
	dest := filepath.Join(t.TempDir(), "restored.txt")
	if err = s.ExportFile(files[0].ID, dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "confidential file" {
		t.Fatalf("unexpected exported data: %q", got)
	}
}

func TestProfileAndSettings(t *testing.T) {
	s := newTestStore(t)
	if err := s.UpdateProfile("Sherzod"); err != nil {
		t.Fatal(err)
	}
	p, err := s.Profile()
	if err != nil || p.Name != "Sherzod" || !strings.HasPrefix(p.NoorID, "NOOR-") {
		t.Fatalf("profile=%+v err=%v", p, err)
	}
	if err = s.SetSetting("server_url", "https://example.invalid"); err != nil {
		t.Fatal(err)
	}
	v, err := s.Setting("server_url")
	if err != nil || v != "https://example.invalid" {
		t.Fatalf("setting=%q err=%v", v, err)
	}
}

func TestMissingMasterKeyDoesNotSilentlyResetEncryptedData(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	contactID, err := s.CreateGroup("Keep Data")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddMessage(contactID, "must remain decryptable"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "master.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "master.key is missing") {
		t.Fatalf("expected missing-key safety error, got %v", err)
	}
}
