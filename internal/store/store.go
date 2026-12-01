package store

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"noor/internal/crypto"
	"noor/internal/database"
	"noor/internal/identity"
)

type Store struct {
	DB          *database.DB
	Dir         string
	FilesDir    string
	key         []byte
	fingerprint string
	noorID      string
	ident       *identity.Identity
}

type Contact struct {
	ID           int64
	NoorID, Name string
}
type Conversation struct {
	ID          int64
	Kind, Title string
	PeerID      int64
	Updated     string
}
type Message struct {
	ID                    int64
	Sender, Body, Created string
}
type File struct {
	ID                              int64
	Name, StoredName, Hash, Created string
	Size                            int64
}
type Device struct {
	ID                         int64
	Name, Fingerprint, Created string
	Active                     bool
}
type Profile struct{ Name, NoorID string }
type identityFile struct {
	SigningPrivate  string `json:"signing_private"`
	SigningPublic   string `json:"signing_public"`
	ExchangePrivate string `json:"exchange_private"`
	ExchangePublic  string `json:"exchange_public"`
}

func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("data directory is empty")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, fmt.Errorf("protect data directory: %w", err)
	}
	db, err := database.Open(filepath.Join(dir, "noor.sqlite"), 1, 1)
	if err != nil {
		return nil, err
	}
	if err := db.Migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	_ = os.Chmod(filepath.Join(dir, "noor.sqlite"), 0600)
	s := &Store{DB: db, Dir: dir, FilesDir: filepath.Join(dir, "files")}
	if err := os.MkdirAll(s.FilesDir, 0700); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.loadMasterKey(); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.loadIdentity(); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.ensureProfile(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.DB.Close() }
func (s *Store) loadMasterKey() error {
	path := filepath.Join(s.Dir, "master.key")
	b, err := os.ReadFile(path)
	if err == nil {
		if chmodErr := os.Chmod(path, 0600); chmodErr != nil {
			return chmodErr
		}
		if len(b) != 32 {
			return errors.New("invalid master.key length; restore from backup or remove it only if data can be discarded")
		}
		s.key = b
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	// Never silently replace a missing key when encrypted records already exist.
	var encryptedRecords int
	if queryErr := s.DB.QueryRow("SELECT (SELECT COUNT(*) FROM messages) + (SELECT COUNT(*) FROM local_files)").Scan(&encryptedRecords); queryErr != nil {
		return queryErr
	}
	if encryptedRecords > 0 {
		return errors.New("master.key is missing while encrypted data exists; restore the original key from a backup")
	}
	b = make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	s.key = b
	return nil
}
func (s *Store) loadIdentity() error {
	path := filepath.Join(s.Dir, "identity.json")
	b, err := os.ReadFile(path)
	if err == nil {
		if chmodErr := os.Chmod(path, 0600); chmodErr != nil {
			return chmodErr
		}
		var v identityFile
		if err = json.Unmarshal(b, &v); err != nil {
			return fmt.Errorf("read identity: %w", err)
		}
		pub, err := base64.StdEncoding.DecodeString(v.SigningPublic)
		if err != nil {
			return err
		}
		priv, err := base64.StdEncoding.DecodeString(v.SigningPrivate)
		if err != nil {
			return err
		}
		if len(pub) != ed25519.PublicKeySize || len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv[ed25519.SeedSize:], pub) {
			return errors.New("invalid signing identity")
		}
		xprivRaw, err := base64.StdEncoding.DecodeString(v.ExchangePrivate)
		if err != nil {
			return fmt.Errorf("invalid exchange private key: %w", err)
		}
		xpubRaw, err := base64.StdEncoding.DecodeString(v.ExchangePublic)
		if err != nil {
			return fmt.Errorf("invalid exchange public key: %w", err)
		}
		xpriv, err := ecdh.X25519().NewPrivateKey(xprivRaw)
		if err != nil || !bytes.Equal(xpriv.PublicKey().Bytes(), xpubRaw) {
			return errors.New("invalid exchange identity")
		}
		s.ident = &identity.Identity{SigningPrivate: priv, SigningPublic: pub, ExchangePrivate: xpriv, ExchangePublic: xpriv.PublicKey()}
		sum := sha256.Sum256(pub)
		s.fingerprint = hex.EncodeToString(sum[:])
		s.noorID = makeNoorID(s.fingerprint)
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	xpriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	v := identityFile{SigningPrivate: base64.StdEncoding.EncodeToString(priv), SigningPublic: base64.StdEncoding.EncodeToString(pub), ExchangePrivate: base64.StdEncoding.EncodeToString(xpriv.Bytes()), ExchangePublic: base64.StdEncoding.EncodeToString(xpriv.PublicKey().Bytes())}
	b, err = json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(path, b, 0600); err != nil {
		return err
	}
	s.ident = &identity.Identity{SigningPrivate: priv, SigningPublic: pub, ExchangePrivate: xpriv, ExchangePublic: xpriv.PublicKey()}
	sum := sha256.Sum256(pub)
	s.fingerprint = hex.EncodeToString(sum[:])
	s.noorID = makeNoorID(s.fingerprint)
	return nil
}
// makeNoorID is kept for local-only vaults that have not yet registered with the Hub.
// Real 9-digit IDs are assigned by the server on register/login and stored in the profile.
func makeNoorID(fp string) string {
	// Temporary local placeholder until Hub assigns a real 9-digit ID.
	// Format remains distinguishable so migration can detect it.
	sum := sha256.Sum256([]byte(fp))
	n := int(sum[0])<<16 | int(sum[1])<<8 | int(sum[2])
	return fmt.Sprintf("%09d", 900000000+(n%100000000))
}
func (s *Store) ensureProfile() error {
	var n string
	err := s.DB.QueryRow("SELECT noor_id FROM local_profile WHERE id=1").Scan(&n)
	if err == nil {
		s.noorID = n
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "NOOR device"
	}
	_, err = s.DB.Exec("INSERT INTO local_profile(id,display_name,noor_id) VALUES(1,?,?)", host, s.noorID)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec("INSERT INTO local_devices(device_name,fingerprint,active) VALUES(?,?,1)", host, s.fingerprint)
	return err
}
func (s *Store) Profile() (Profile, error) {
	var p Profile
	err := s.DB.QueryRow("SELECT display_name,noor_id FROM local_profile WHERE id=1").Scan(&p.Name, &p.NoorID)
	return p, err
}
func (s *Store) UpdateProfile(name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 64 {
		return errors.New("name must contain 1-64 characters")
	}
	_, err := s.DB.Exec("UPDATE local_profile SET display_name=? WHERE id=1", name)
	return err
}
func (s *Store) Fingerprint() string { return s.fingerprint }

// Identity returns the local device identity (signing and exchange keys).
func (s *Store) Identity() *identity.Identity { return s.ident }
func (s *Store) Contacts() ([]Contact, error) {
	rows, err := s.DB.Query("SELECT id,noor_id,display_name FROM contacts ORDER BY display_name COLLATE NOCASE")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Contact
	for rows.Next() {
		var c Contact
		if err := rows.Scan(&c.ID, &c.NoorID, &c.Name); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
func (s *Store) AddContact(noorID, name string) error {
	noorID = strings.TrimSpace(noorID)
	name = strings.TrimSpace(name)
	// Accept only pure 9-digit NOOR ID
	if len(noorID) != 9 || !isDigits(noorID) {
		return errors.New("NOOR ID faqat 9 xonali raqam bo'lishi kerak (masalan 482917365)")
	}
	if name == "" {
		name = noorID // auto-fill name with ID if not provided; will be updated later by directory
	}
	if len([]rune(name)) > 64 {
		return errors.New("ism juda uzun")
	}
	_, err := s.DB.Exec("INSERT INTO contacts(noor_id,display_name) VALUES(?,?)", noorID, name)
	if err != nil {
		return errors.New("bu NOOR ID allaqachon mavjud yoki saqlab bo'lmadi")
	}
	return nil
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
func (s *Store) DeleteContact(id int64) error {
	_, err := s.DB.Exec("DELETE FROM contacts WHERE id=?", id)
	return err
}
func (s *Store) ContactByNoorID(noorID string) (Contact, error) {
	var c Contact
	err := s.DB.QueryRow("SELECT id,noor_id,display_name FROM contacts WHERE noor_id=?", strings.TrimSpace(noorID)).Scan(&c.ID, &c.NoorID, &c.Name)
	return c, err
}
func (s *Store) Conversations(kind string) ([]Conversation, error) {
	rows, err := s.DB.Query("SELECT id,kind,title,COALESCE(peer_contact_id,0),updated_at FROM conversations WHERE kind=? ORDER BY updated_at DESC,id DESC", kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Conversation
	for rows.Next() {
		var c Conversation
		if err := rows.Scan(&c.ID, &c.Kind, &c.Title, &c.PeerID, &c.Updated); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
func (s *Store) CreatePrivate(noorID string) (int64, error) {
	c, err := s.ContactByNoorID(noorID)
	if err != nil {
		return 0, errors.New("kontakt topilmadi; avval Contacts bo'limida qo'shing")
	}
	var id int64
	err = s.DB.QueryRow("SELECT id FROM conversations WHERE kind='private' AND peer_contact_id=?", c.ID).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	res, err := s.DB.Exec("INSERT INTO conversations(kind,title,peer_contact_id) VALUES('private',?,?)", c.Name, c.ID)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}
func (s *Store) CreateGroup(title string) (int64, error) {
	title = strings.TrimSpace(title)
	if title == "" || len([]rune(title)) > 64 {
		return 0, errors.New("group name must contain 1-64 characters")
	}
	res, err := s.DB.Exec("INSERT INTO conversations(kind,title) VALUES('group',?)", title)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}
func (s *Store) Messages(conversationID int64) ([]Message, error) {
	rows, err := s.DB.Query("SELECT id,sender,nonce,ciphertext,created_at FROM messages WHERE conversation_id=? ORDER BY id", conversationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Message
	for rows.Next() {
		var m Message
		var nonce, cipher []byte
		if err := rows.Scan(&m.ID, &m.Sender, &nonce, &cipher, &m.Created); err != nil {
			return nil, err
		}
		aad := []byte(fmt.Sprintf("noor-message:%d:%s", conversationID, m.Sender))
		plain, err := cryptobox.Decrypt(s.key, nonce, cipher, aad)
		if err != nil {
			m.Body = "[decryption failed]"
		} else {
			m.Body = string(plain)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
func (s *Store) AddMessage(conversationID int64, body string) error {
	body = strings.TrimSpace(body)
	if body == "" {
		return errors.New("message is empty")
	}
	if len(body) > 16*1024 {
		return errors.New("message is too long (max 16 KiB)")
	}
	p, err := s.Profile()
	if err != nil {
		return err
	}
	aad := []byte(fmt.Sprintf("noor-message:%d:%s", conversationID, p.Name))
	nonce, cipher, err := cryptobox.Encrypt(s.key, []byte(body), aad)
	if err != nil {
		return err
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec("INSERT INTO messages(conversation_id,sender,nonce,ciphertext) VALUES(?,?,?,?)", conversationID, p.Name, nonce, cipher)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE conversations SET updated_at=? WHERE id=?", time.Now().UTC().Format(time.RFC3339), conversationID); err != nil {
		return err
	}
	if _, err = res.LastInsertId(); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) Files() ([]File, error) {
	rows, err := s.DB.Query("SELECT id,original_name,stored_name,size,sha256,created_at FROM local_files ORDER BY id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []File
	for rows.Next() {
		var f File
		if err := rows.Scan(&f.ID, &f.Name, &f.StoredName, &f.Size, &f.Hash, &f.Created); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}
func (s *Store) ImportFile(path string) error {
	path = strings.TrimSpace(path)
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("only regular files can be imported")
	}
	if st.Size() > 100*1024*1024 {
		return errors.New("file is larger than 100 MiB")
	}
	plain, err := io.ReadAll(io.LimitReader(f, 100*1024*1024+1))
	if err != nil {
		return err
	}
	if len(plain) > 100*1024*1024 {
		return errors.New("file grew beyond the 100 MiB import limit")
	}
	sum := sha256.Sum256(plain)
	idBytes := make([]byte, 16)
	if _, err = rand.Read(idBytes); err != nil {
		return err
	}
	stored := hex.EncodeToString(idBytes) + ".noor"
	aad := []byte("noor-file:" + stored)
	nonce, cipher, err := cryptobox.Encrypt(s.key, plain, aad)
	if err != nil {
		return err
	}
	blob := append(nonce, cipher...)
	dest := filepath.Join(s.FilesDir, stored)
	if err = os.WriteFile(dest, blob, 0600); err != nil {
		return err
	}
	_, err = s.DB.Exec("INSERT INTO local_files(original_name,stored_name,size,sha256) VALUES(?,?,?,?)", filepath.Base(path), stored, len(plain), hex.EncodeToString(sum[:]))
	if err != nil {
		os.Remove(dest)
		return err
	}
	return nil
}
func (s *Store) ExportFile(id int64, dest string) error {
	var name, stored, hash string
	var size int64
	err := s.DB.QueryRow("SELECT original_name,stored_name,size,sha256 FROM local_files WHERE id=?", id).Scan(&name, &stored, &size, &hash)
	if err != nil {
		return err
	}
	if !validStoredName(stored) {
		return errors.New("invalid stored file reference")
	}
	name = filepath.Base(name)
	blob, err := os.ReadFile(filepath.Join(s.FilesDir, stored))
	if err != nil {
		return err
	}
	const nonceSize = 24
	if len(blob) < nonceSize {
		return errors.New("stored file is corrupted")
	}
	plain, err := cryptobox.Decrypt(s.key, blob[:nonceSize], blob[nonceSize:], []byte("noor-file:"+stored))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(plain)
	if hex.EncodeToString(sum[:]) != hash || int64(len(plain)) != size {
		return errors.New("file integrity check failed")
	}
	dest = strings.TrimSpace(dest)
	if dest == "" {
		dest = name
	}
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("cannot create export without overwriting an existing file: %w", err)
	}
	if _, err := out.Write(plain); err != nil {
		_ = out.Close()
		_ = os.Remove(dest)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dest)
		return err
	}
	return out.Close()
}
func (s *Store) DeleteFile(id int64) error {
	var stored string
	err := s.DB.QueryRow("SELECT stored_name FROM local_files WHERE id=?", id).Scan(&stored)
	if err != nil {
		return err
	}
	if !validStoredName(stored) {
		return errors.New("invalid stored file reference")
	}
	if _, err = s.DB.Exec("DELETE FROM local_files WHERE id=?", id); err != nil {
		return err
	}
	err = os.Remove(filepath.Join(s.FilesDir, stored))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
func validStoredName(name string) bool {
	return name != "" && filepath.Base(name) == name && strings.HasSuffix(name, ".noor") && !strings.ContainsAny(name, `/\\`)
}

func (s *Store) Devices() ([]Device, error) {
	rows, err := s.DB.Query("SELECT id,device_name,fingerprint,active,created_at FROM local_devices ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		var active int
		if err := rows.Scan(&d.ID, &d.Name, &d.Fingerprint, &active, &d.Created); err != nil {
			return nil, err
		}
		d.Active = active == 1
		out = append(out, d)
	}
	return out, rows.Err()
}
func (s *Store) RenameDevice(name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 64 {
		return errors.New("device name must contain 1-64 characters")
	}
	_, err := s.DB.Exec("UPDATE local_devices SET device_name=? WHERE id=(SELECT MIN(id) FROM local_devices)", name)
	return err
}
func (s *Store) Setting(key string) (string, error) {
	var v string
	err := s.DB.QueryRow("SELECT value FROM app_settings WHERE key=?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}
func (s *Store) SetSetting(key, value string) error {
	_, err := s.DB.Exec("INSERT INTO app_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)
	return err
}
