package logging

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedactsSensitiveFields(t *testing.T) {
	var buf bytes.Buffer
	log := New("info", "text", &buf)
	log.Info("auth check",
		"user", "alice",
		"password", "super-secret-123",
		"private_key", "deadbeef",
		"ipc_token", "tok-999",
	)
	out := buf.String()
	if strings.Contains(out, "super-secret-123") || strings.Contains(out, "deadbeef") || strings.Contains(out, "tok-999") {
		t.Fatalf("sensitive material leaked into log: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") || !strings.Contains(out, "alice") {
		t.Fatalf("expected redacted placeholder and non-sensitive fields: %s", out)
	}
}

func TestOpenFileAndReadTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "logs", "noor.log")
	f, log, err := OpenFile(p, "info", "text", false)
	if err != nil {
		t.Fatalf("open file: %v", err)
	}
	for i := 0; i < 10; i++ {
		log.Info("line", "idx", i)
	}
	_ = f.Close()

	lines, err := ReadTail(p, 4)
	if err != nil {
		t.Fatalf("read tail: %v", err)
	}
	if len(lines) != 4 {
		t.Fatalf("got %d lines, want 4", len(lines))
	}
}
