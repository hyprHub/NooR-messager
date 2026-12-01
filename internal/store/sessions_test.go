package store

import "testing"

func TestSessionAndPreKeyPersistence(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Save("NOOR-000002/7", []byte("holat")); err != nil {
		t.Fatal(err)
	}
	if k, _ := s.LoadPreKeys(); k != nil {
		t.Fatal("unexpected prekeys")
	}
	s.Close()
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b, ok, err := s.Load("NOOR-000002/7")
	if err != nil || !ok || string(b) != "holat" {
		t.Fatalf("load: %q %v %v", b, ok, err)
	}
	// Diskdagi qiymat ochiq matn emasligini tekshiramiz.
	var raw []byte
	_ = s.DB.QueryRow("SELECT blob FROM local_sessions").Scan(&raw)
	if string(raw) == "holat" {
		t.Fatal("session stored in plaintext")
	}
}
