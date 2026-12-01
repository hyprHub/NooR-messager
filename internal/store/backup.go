package store

import (
	"archive/zip"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// BackupTo creates a consistent encrypted-vault backup. It includes the
// database, the local encryption key, the device identity, and encrypted files.
func (s *Store) BackupTo(destination string) error {
	destination = filepath.Clean(strings.TrimSpace(destination))
	if destination == "." || destination == "" {
		return fmt.Errorf("backup destination is empty")
	}
	if _, err := os.Stat(destination); err == nil {
		return fmt.Errorf("backup destination already exists: %s", destination)
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(filepath.Dir(destination), ".noor-backup-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	snapshot := filepath.Join(tmpDir, "noor.sqlite")
	// VACUUM INTO reads a transactionally consistent SQLite snapshot and
	// avoids copying a live WAL database file-by-file.
	quoted := strings.ReplaceAll(snapshot, "'", "''")
	if _, err = s.DB.Exec("VACUUM INTO '" + quoted + "'"); err != nil {
		return fmt.Errorf("create database snapshot: %w", err)
	}

	out, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	zipWriter := zip.NewWriter(out)
	addFile := func(source, name string) error {
		in, err := os.Open(source)
		if err != nil {
			return err
		}
		defer in.Close()
		info, err := os.Stat(source)
		if err != nil {
			return err
		}
		header, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(name)
		header.Method = zip.Deflate
		w, err := zipWriter.CreateHeader(header)
		if err != nil {
			return err
		}
		_, err = io.Copy(w, in)
		return err
	}
	files := []struct{ path, name string }{
		{snapshot, "noor.sqlite"},
		{filepath.Join(s.Dir, "master.key"), "master.key"},
		{filepath.Join(s.Dir, "identity.json"), "identity.json"},
	}
	for _, f := range files {
		if err = addFile(f.path, f.name); err != nil {
			_ = zipWriter.Close()
			_ = out.Close()
			_ = os.Remove(destination)
			return fmt.Errorf("add %s to backup: %w", f.name, err)
		}
	}
	entries, err := os.ReadDir(s.FilesDir)
	if err != nil {
		_ = zipWriter.Close()
		_ = out.Close()
		_ = os.Remove(destination)
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".noor") {
			continue
		}
		if err = addFile(filepath.Join(s.FilesDir, entry.Name()), filepath.Join("files", entry.Name())); err != nil {
			_ = zipWriter.Close()
			_ = out.Close()
			_ = os.Remove(destination)
			return fmt.Errorf("add encrypted file %s: %w", entry.Name(), err)
		}
	}
	if err = zipWriter.Close(); err != nil {
		_ = out.Close()
		_ = os.Remove(destination)
		return err
	}
	if err = out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(destination)
		return err
	}
	if err = out.Close(); err != nil {
		_ = os.Remove(destination)
		return err
	}
	return nil
}

// RestoreFrom only restores into a directory that does not already contain
// user data. This prevents an accidental overwrite of an existing NOOR vault.
func RestoreFrom(archivePath, targetDir string) error {
	archivePath = filepath.Clean(archivePath)
	targetDir = filepath.Clean(targetDir)
	if archivePath == "." || targetDir == "." || targetDir == "" {
		return fmt.Errorf("archive and target paths are required")
	}
	if _, err := os.Stat(targetDir); err == nil {
		entries, readErr := os.ReadDir(targetDir)
		if readErr != nil {
			return readErr
		}
		if len(entries) != 0 {
			return fmt.Errorf("target directory is not empty: %s", targetDir)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(targetDir), 0700); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(filepath.Dir(targetDir), ".noor-restore-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if err := verifyManifest(archivePath); err != nil {
		return fmt.Errorf("backup integrity check failed: %w", err)
	}
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open backup: %w", err)
	}
	defer zr.Close()
	seen := map[string]bool{}
	var totalExpanded uint64
	for _, entry := range zr.File {
		name := filepath.Clean(filepath.FromSlash(entry.Name))
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("unsafe path in backup: %q", entry.Name)
		}
		allowed := name == "noor.sqlite" || name == "master.key" || name == "identity.json" || name == "MANIFEST.sha256" ||
			(strings.HasPrefix(name, "files"+string(os.PathSeparator)) && strings.HasSuffix(name, ".noor"))
		if !allowed {
			return fmt.Errorf("unexpected backup entry: %q", entry.Name)
		}
		if seen[name] {
			return fmt.Errorf("duplicate backup entry: %q", name)
		}
		seen[name] = true
		destination := filepath.Join(staging, name)
		if entry.FileInfo().IsDir() {
			return fmt.Errorf("unexpected directory entry: %q", name)
		}
		if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
			return err
		}
		if entry.UncompressedSize64 > 150*1024*1024 {
			return fmt.Errorf("backup entry too large: %q", name)
		}
		totalExpanded += entry.UncompressedSize64
		if totalExpanded > 1024*1024*1024 {
			return fmt.Errorf("backup expands beyond 1 GiB")
		}
		in, err := entry.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			in.Close()
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(in, 150*1024*1024+1))
		closeInErr := in.Close()
		closeOutErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeInErr != nil {
			return closeInErr
		}
		if closeOutErr != nil {
			return closeOutErr
		}
		if info, err := os.Stat(destination); err != nil {
			return err
		} else if info.Size() > 150*1024*1024 {
			return fmt.Errorf("backup entry too large: %q", name)
		}
	}
	for _, required := range []string{"noor.sqlite", "master.key", "identity.json"} {
		if !seen[required] {
			return fmt.Errorf("backup is missing %s", required)
		}
	}
	key, err := os.ReadFile(filepath.Join(staging, "master.key"))
	if err != nil || len(key) != 32 {
		return fmt.Errorf("backup contains invalid master.key")
	}
	if err := os.Chmod(staging, 0700); err != nil {
		return err
	}
	if _, err := os.Stat(targetDir); err == nil {
		if err := os.Remove(targetDir); err != nil {
			return err
		}
	}
	if err := os.Rename(staging, targetDir); err != nil {
		return err
	}
	return nil
}

// --- Phase 10: password-protected backup + integrity manifest ---

const (
	backupMagic  = "NOORBAK1"
	backupAAD    = "NOOR-BACKUP-v1"
	wrapSaltLen  = 16
	wrapNonceLen = 24 // XChaCha20-Poly1305
	wrapKeyLen   = 32
	wrapMemKiB   = 64 * 1024
	wrapTime     = 3
	wrapParallel = 2
)

// BackupToProtected creates a password-wrapped backup.
// Format: magic(8) || salt(16) || nonce(24) || ciphertext
// Ciphertext is the ordinary zip from BackupTo, sealed with
// Argon2id(passphrase, salt) -> XChaCha20-Poly1305 key.
func (s *Store) BackupToProtected(destination, passphrase string) error {
	if len(passphrase) < 12 {
		return fmt.Errorf("backup passphrase must be at least 12 characters")
	}
	destination = filepath.Clean(strings.TrimSpace(destination))
	if destination == "." || destination == "" {
		return fmt.Errorf("backup destination is empty")
	}
	if _, err := os.Stat(destination); err == nil {
		return fmt.Errorf("backup destination already exists: %s", destination)
	} else if !os.IsNotExist(err) {
		return err
	}

	// Build plain zip into a path that does not yet exist (BackupTo refuses overwrite).
	tmpPath := filepath.Join(filepath.Dir(destination), fmt.Sprintf(".noor-bak-%d-%d.zip", os.Getpid(), time.Now().UnixNano()))
	defer os.Remove(tmpPath)

	if err := s.BackupTo(tmpPath); err != nil {
		return err
	}
	// Append manifest with SHA-256 of each entry into a new zip.
	manifested, err := addManifestToZip(tmpPath)
	if err != nil {
		return err
	}
	defer os.Remove(manifested)

	plain, err := os.ReadFile(manifested)
	if err != nil {
		return err
	}

	salt := make([]byte, wrapSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	key := argon2.IDKey([]byte(passphrase), salt, wrapTime, wrapMemKiB, wrapParallel, wrapKeyLen)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return err
	}
	nonce := make([]byte, wrapNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ct := aead.Seal(nil, nonce, plain, []byte(backupAAD))

	out, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	// header
	if _, err = out.Write([]byte(backupMagic)); err != nil {
		_ = out.Close()
		_ = os.Remove(destination)
		return err
	}
	if _, err = out.Write(salt); err != nil {
		_ = out.Close()
		_ = os.Remove(destination)
		return err
	}
	if _, err = out.Write(nonce); err != nil {
		_ = out.Close()
		_ = os.Remove(destination)
		return err
	}
	if _, err = out.Write(ct); err != nil {
		_ = out.Close()
		_ = os.Remove(destination)
		return err
	}
	if err = out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(destination)
		return err
	}
	if err = out.Close(); err != nil {
		_ = os.Remove(destination)
		return err
	}
	return nil
}

// RestoreFromProtected opens a password-wrapped backup and restores it.
func RestoreFromProtected(archivePath, targetDir, passphrase string) error {
	raw, err := os.ReadFile(archivePath)
	if err != nil {
		return err
	}
	min := 8 + wrapSaltLen + wrapNonceLen + 16
	if len(raw) < min {
		return fmt.Errorf("backup too short or not a protected archive")
	}
	if string(raw[:8]) != backupMagic {
		// Fall back: maybe plain zip
		return fmt.Errorf("not a protected NOOR backup (bad magic); use plain RestoreFrom for unprotected archives")
	}
	salt := raw[8 : 8+wrapSaltLen]
	nonce := raw[8+wrapSaltLen : 8+wrapSaltLen+wrapNonceLen]
	ct := raw[8+wrapSaltLen+wrapNonceLen:]

	key := argon2.IDKey([]byte(passphrase), salt, wrapTime, wrapMemKiB, wrapParallel, wrapKeyLen)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return err
	}
	plain, err := aead.Open(nil, nonce, ct, []byte(backupAAD))
	if err != nil {
		return fmt.Errorf("wrong passphrase or corrupted backup")
	}

	tmp, err := os.CreateTemp("", ".noor-restore-*.zip")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err = tmp.Write(plain); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err = tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	defer os.Remove(tmpPath)

	if err := verifyManifest(tmpPath); err != nil {
		return fmt.Errorf("backup integrity check failed: %w", err)
	}
	return RestoreFrom(tmpPath, targetDir)
}

// addManifestToZip copies src zip and adds MANIFEST.sha256 listing every entry hash.
func addManifestToZip(src string) (string, error) {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return "", err
	}
	defer zr.Close()

	dst, err := os.CreateTemp(filepath.Dir(src), ".noor-manif-*.zip")
	if err != nil {
		return "", err
	}
	dstPath := dst.Name()
	zw := zip.NewWriter(dst)

	var lines []string
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			_ = zw.Close()
			_ = dst.Close()
			_ = os.Remove(dstPath)
			return "", err
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			_ = zw.Close()
			_ = dst.Close()
			_ = os.Remove(dstPath)
			return "", err
		}
		sum := sha256.Sum256(data)
		lines = append(lines, fmt.Sprintf("%x  %s", sum, f.Name))

		hdr := &zip.FileHeader{Name: f.Name, Method: zip.Deflate}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			_ = dst.Close()
			_ = os.Remove(dstPath)
			return "", err
		}
		if _, err = w.Write(data); err != nil {
			_ = zw.Close()
			_ = dst.Close()
			_ = os.Remove(dstPath)
			return "", err
		}
	}
	// Write manifest last
	mw, err := zw.Create("MANIFEST.sha256")
	if err != nil {
		_ = zw.Close()
		_ = dst.Close()
		_ = os.Remove(dstPath)
		return "", err
	}
	if _, err = mw.Write([]byte(strings.Join(lines, "\n") + "\n")); err != nil {
		_ = zw.Close()
		_ = dst.Close()
		_ = os.Remove(dstPath)
		return "", err
	}
	if err = zw.Close(); err != nil {
		_ = dst.Close()
		_ = os.Remove(dstPath)
		return "", err
	}
	if err = dst.Close(); err != nil {
		_ = os.Remove(dstPath)
		return "", err
	}
	return dstPath, nil
}

func verifyManifest(zipPath string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

	// Optional: if no manifest, accept (backward compatible with plain backups)
	var manif *zip.File
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		if f.Name == "MANIFEST.sha256" {
			manif = f
			continue
		}
		files[f.Name] = f
	}
	if manif == nil {
		return nil
	}
	rc, err := manif.Open()
	if err != nil {
		return err
	}
	body, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 2 {
			return fmt.Errorf("bad manifest line")
		}
		wantHex, name := parts[0], parts[1]
		f, ok := files[name]
		if !ok {
			return fmt.Errorf("manifest lists missing file %q", name)
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		if fmt.Sprintf("%x", sum) != wantHex {
			return fmt.Errorf("checksum mismatch for %s", name)
		}
	}
	return nil
}
