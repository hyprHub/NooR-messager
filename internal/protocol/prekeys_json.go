package protocol

import (
	"crypto/ecdh"
	"encoding/json"
	"errors"
)

type localPreKeysJSON struct {
	SignedID  uint32            `json:"signed_id"`
	Signed    []byte            `json:"signed"`
	SignedSig []byte            `json:"signed_sig"`
	OneTime   map[uint32][]byte `json:"one_time"`
}

// Marshal maxfiy prekey'larni serializatsiya qiladi. Natijani FAQAT shifrlab saqlang.
func (l *LocalPreKeys) Marshal() ([]byte, error) {
	j := localPreKeysJSON{SignedID: l.SignedID, Signed: l.Signed.Bytes(), SignedSig: l.SignedSig, OneTime: map[uint32][]byte{}}
	for id, k := range l.OneTime {
		j.OneTime[id] = k.Bytes()
	}
	return json.Marshal(j)
}

// UnmarshalPreKeys Marshal natijasini tiklaydi.
func UnmarshalPreKeys(b []byte) (*LocalPreKeys, error) {
	var j localPreKeysJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, err
	}
	if j.SignedID == 0 {
		return nil, errors.New("invalid prekeys")
	}
	spk, err := ecdh.X25519().NewPrivateKey(j.Signed)
	if err != nil {
		return nil, err
	}
	l := &LocalPreKeys{SignedID: j.SignedID, Signed: spk, SignedSig: j.SignedSig, OneTime: map[uint32]*ecdh.PrivateKey{}}
	for id, raw := range j.OneTime {
		k, err := ecdh.X25519().NewPrivateKey(raw)
		if err != nil {
			return nil, err
		}
		l.OneTime[id] = k
	}
	return l, nil
}
