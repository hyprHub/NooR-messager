package client

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"noor/internal/database"
	"noor/internal/identity"
	"noor/internal/server"
)

func TestNewRejectsInsecureRemote(t *testing.T) {
	for _, u := range []string{"http://example.com", "ftp://x", "nothing", ""} {
		if _, err := New(u); err == nil {
			t.Errorf("New(%q) should fail", u)
		}
	}
	for _, u := range []string{"https://hub.example.com", "http://127.0.0.1:7777", "http://localhost:7777"} {
		if _, err := New(u); err != nil {
			t.Errorf("New(%q): %v", u, err)
		}
	}
}

func TestRegisterLoginRoundTrip(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "hub.sqlite"), 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer((&server.Server{DB: db}).Handler())
	defer ts.Close()
	id, _ := identity.Generate()
	ctx := context.Background()
	c, err := New(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.Register(ctx, id, "alice_01", "correct-horse-battery", "Alice", "laptop")
	if err != nil || s.NoorID != "NOOR-000001" {
		t.Fatalf("register: %+v %v", s, err)
	}
	if err = c.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Me(ctx); err == nil {
		t.Fatal("Me should fail after logout")
	}
	s2, err := c.Login(ctx, id, "alice_01", "correct-horse-battery", "laptop")
	if err != nil || s2.DeviceID != s.DeviceID {
		t.Fatalf("login: %+v %v", s2, err)
	}
	me, err := c.Me(ctx)
	if err != nil || me.NoorID != "NOOR-000001" || me.Username != "alice_01" {
		t.Fatalf("me: %+v %v", me, err)
	}
	if _, err = c.Login(ctx, id, "alice_01", "wrong-password-here", "laptop"); err == nil {
		t.Fatal("wrong password accepted")
	}
}
