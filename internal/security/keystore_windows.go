//go:build windows

package security

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// StorePlatformKey protects the 32-byte wrap key using Windows DPAPI
// (CryptProtectData) bound to the current Windows user account and writes the
// encrypted blob to disk.
func StorePlatformKey(account string, key []byte) error {
	if len(key) != 32 {
		return errors.New("key must be 32 bytes")
	}
	in := windows.DataBlob{
		Size: uint32(len(key)),
		Data: &key[0],
	}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, windows.StringToUTF16Ptr("NOOR Keystore"), nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))

	protected := unsafe.Slice(out.Data, out.Size)
	p := dpapiKeyPath(account)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	return os.WriteFile(p, protected, 0600)
}

// LoadPlatformKey unprotects the Windows DPAPI blob for the current user.
func LoadPlatformKey(account string) ([]byte, error) {
	p := dpapiKeyPath(account)
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New("empty DPAPI blob")
	}
	in := windows.DataBlob{
		Size: uint32(len(data)),
		Data: &data[0],
	}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))

	plain := make([]byte, out.Size)
	copy(plain, unsafe.Slice(out.Data, out.Size))
	if len(plain) != 32 {
		return nil, errors.New("invalid unwrapped key length")
	}
	return plain, nil
}

func dpapiKeyPath(account string) string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = os.TempDir()
	}
	// Ensure a safe filename from account
	safe := make([]byte, 0, len(account))
	for i := 0; i < len(account); i++ {
		c := account[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			safe = append(safe, c)
		}
	}
	if len(safe) == 0 {
		var r [8]byte
		_, _ = rand.Read(r[:])
		return filepath.Join(dir, "NOOR", "dpapi.key")
	}
	return filepath.Join(dir, "NOOR", string(safe)+".dpapi")
}
