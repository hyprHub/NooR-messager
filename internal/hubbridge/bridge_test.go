package hubbridge

import (
	"path/filepath"
	"testing"

	"noor/internal/store"
)

func TestSaveLoadSession(t *testing.T) {
	dir := t.TempDir()
	s, err := store.Open(filepath.Join(dir, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	hs := store.HubSession{
		ServerURL: "http://127.0.0.1:7777",
		Token:     "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
		NoorID:    "NOOR-000001",
		Username:  "alice",
		DeviceID:  3,
	}
	if err := s.SaveHubSession(hs); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.LoadHubSession()
	if err != nil || !ok {
		t.Fatalf("load: ok=%v err=%v", ok, err)
	}
	if got.Token != hs.Token || got.DeviceID != 3 || got.NoorID != hs.NoorID {
		t.Fatalf("mismatch: %+v", got)
	}
	if err := s.ClearHubSession(); err != nil {
		t.Fatal(err)
	}
	_, ok, _ = s.LoadHubSession()
	if ok {
		t.Fatal("expected cleared session")
	}
}
