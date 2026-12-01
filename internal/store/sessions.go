package store

import (
	"context"
	"database/sql"
	"errors"

	crypto "noor/internal/crypto"
	"noor/internal/protocol"
)

// Load/Save messaging.SessionStore interfeysini bajaradi; holat master kalit bilan shifrlanadi.
func (s *Store) Load(peer string) ([]byte, bool, error) {
	var nonce, ct []byte
	err := s.DB.QueryRowContext(context.Background(), "SELECT nonce,blob FROM local_sessions WHERE peer=?", peer).Scan(&nonce, &ct)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	pt, err := crypto.Decrypt(s.key, nonce, ct, []byte("session:"+peer))
	return pt, err == nil, err
}

func (s *Store) Save(peer string, state []byte) error {
	nonce, ct, err := crypto.Encrypt(s.key, state, []byte("session:"+peer))
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(context.Background(), `INSERT INTO local_sessions(peer,nonce,blob) VALUES(?,?,?)
 ON CONFLICT(peer) DO UPDATE SET nonce=excluded.nonce,blob=excluded.blob,updated_at=CURRENT_TIMESTAMP`, peer, nonce, ct)
	return err
}

// SavePreKeys maxfiy prekey'larni shifrlab saqlaydi.
func (s *Store) SavePreKeys(k *protocol.LocalPreKeys) error {
	raw, err := k.Marshal()
	if err != nil {
		return err
	}
	nonce, ct, err := crypto.Encrypt(s.key, raw, []byte("prekeys"))
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(context.Background(), `INSERT INTO local_prekeys(id,nonce,blob) VALUES(1,?,?)
 ON CONFLICT(id) DO UPDATE SET nonce=excluded.nonce,blob=excluded.blob`, nonce, ct)
	return err
}

// LoadPreKeys saqlangan prekey'larni qaytaradi; yo'q bo'lsa (nil, nil).
func (s *Store) LoadPreKeys() (*protocol.LocalPreKeys, error) {
	var nonce, ct []byte
	err := s.DB.QueryRowContext(context.Background(), "SELECT nonce,blob FROM local_prekeys WHERE id=1").Scan(&nonce, &ct)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	pt, err := crypto.Decrypt(s.key, nonce, ct, []byte("prekeys"))
	if err != nil {
		return nil, err
	}
	return protocol.UnmarshalPreKeys(pt)
}
