// Package messaging Double Ratchet sessiyalarini Hub transporti bilan bog'laydi:
// bir nechta qurilmaga fan-out, birinchi xabarda X3DH sarlavhasi, qabul qilishda
// sessiyani ochish. Hub faqat shifrlangan konvertlarni ko'radi.
package messaging

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"noor/internal/client"
	"noor/internal/identity"
	"noor/internal/protocol"
)

// Hub — Engine'ga kerak bo'lgan transport (client.Client shuni bajaradi).
type Hub interface {
	Bundles(ctx context.Context, noorID string) ([]client.RemoteDevice, error)
	Send(ctx context.Context, toNoorID string, toDevice int64, msgID, groupID string, payload []byte) (bool, error)
	Members(ctx context.Context, groupID string) ([]string, error)
}

// SessionStore sessiya holatini saqlaydi (qiymat — shifrlangan saqlashga mos opaque bayt).
type SessionStore interface {
	Load(peer string) ([]byte, bool, error)
	Save(peer string, state []byte) error
}

// PreKeySaver ixtiyoriy: SessionStore uni bajarsa, bir martalik kalit sarflangach prekey'lar saqlanadi.
type PreKeySaver interface {
	SavePreKeys(*protocol.LocalPreKeys) error
}

// MemStore — testlar uchun xotiradagi SessionStore.
type MemStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *MemStore) Load(p string) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[p]
	return append([]byte(nil), b...), ok, nil
}

func (s *MemStore) Save(p string, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[p] = append([]byte(nil), b...)
	return nil
}

// envelope — Hub'ga ketadigan baytlar. Init faqat peer javob bermaguncha qo'shiladi.
type envelope struct {
	V    int                     `json:"v"`
	Init *protocol.InitialHeader `json:"init,omitempty"`
	Msg  []byte                  `json:"msg"`
}

// record — saqlanadigan sessiya yozuvi.
type record struct {
	Session []byte                  `json:"session"`
	Init    *protocol.InitialHeader `json:"init,omitempty"`
}

type Engine struct {
	ID       *identity.Identity
	Keys     *protocol.LocalPreKeys
	Hub      Hub
	Sessions SessionStore
	// Multi-device: o'z NOOR ID va qurilma ID (sync nusxalari uchun).
	SelfNoorID string
	SelfDevice int64
	mu         sync.Mutex
}

func peerKey(noorID string, device int64) string { return fmt.Sprintf("%s/%d", noorID, device) }

func newMsgID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

var errNoDevices = errors.New("recipient has no devices with published prekeys")

// Send xom baytlarni foydalanuvchining har bir faol qurilmasiga alohida shifrlab yuboradi.
func (e *Engine) Send(ctx context.Context, toNoorID string, plaintext []byte) (int, error) {
	return e.fanout(ctx, toNoorID, "", plaintext, 0)
}

// fanout: skip != 0 bo'lsa shu qurilma o'tkazib yuboriladi (o'z qurilmamiz).
func (e *Engine) fanout(ctx context.Context, to, group string, pt []byte, skip int64) (int, error) {
	all, err := e.Hub.Bundles(ctx, to)
	if err != nil {
		return 0, err
	}
	devs := all[:0:0]
	for _, d := range all {
		if d.DeviceID != skip {
			devs = append(devs, d)
		}
	}
	if len(devs) == 0 {
		return 0, errNoDevices
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	sent := 0
	var firstErr error
	for _, d := range devs {
		if err := e.sendTo(ctx, to, group, d, pt); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("device %d: %w", d.DeviceID, err)
			}
			continue
		}
		sent++
	}
	if sent == 0 {
		return 0, firstErr
	}
	return sent, nil
}

func (e *Engine) sendTo(ctx context.Context, noorID, group string, d client.RemoteDevice, pt []byte) error {
	key := peerKey(noorID, d.DeviceID)
	var rec record
	var sess *protocol.Session
	raw, ok, err := e.Sessions.Load(key)
	if err != nil {
		return err
	}
	if ok {
		if err = json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if sess, err = protocol.UnmarshalSession(rec.Session); err != nil {
			return err
		}
	} else {
		sk, ad, hdr, err := protocol.InitiateX3DH(e.ID, d.Bundle)
		if err != nil {
			return err
		}
		if sess, err = protocol.NewInitiator(sk, ad, d.Bundle.SignedPreKey); err != nil {
			return err
		}
		rec.Init = &hdr
	}
	wire, err := sess.Encrypt(pt)
	if err != nil {
		return err
	}
	// Holatni yuborishdan OLDIN saqlaymiz: ratchet ilgarilagan, kalit qayta ishlatilmasin.
	if rec.Session, err = sess.Marshal(); err != nil {
		return err
	}
	if raw, err = json.Marshal(rec); err != nil {
		return err
	}
	if err = e.Sessions.Save(key, raw); err != nil {
		return err
	}
	payload, err := json.Marshal(envelope{V: 1, Init: rec.Init, Msg: wire})
	if err != nil {
		return err
	}
	id, err := newMsgID()
	if err != nil {
		return err
	}
	_, err = e.Hub.Send(ctx, noorID, d.DeviceID, id, group, payload)
	return err
}

// Receive bitta kiruvchi konvertni ochadi. Muvaffaqiyatsiz bo'lsa sessiya o'zgarmaydi.
func (e *Engine) Receive(in client.Inbound) ([]byte, error) {
	var env envelope
	if err := json.Unmarshal(in.Payload, &env); err != nil || env.V != 1 || len(env.Msg) == 0 {
		return nil, errors.New("malformed envelope")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	key := peerKey(in.SenderNoorID, in.SenderDeviceID)
	var rec record
	var sess *protocol.Session
	raw, ok, err := e.Sessions.Load(key)
	if err != nil {
		return nil, err
	}
	if ok {
		if err = json.Unmarshal(raw, &rec); err != nil {
			return nil, err
		}
		if sess, err = protocol.UnmarshalSession(rec.Session); err != nil {
			return nil, err
		}
	} else {
		if env.Init == nil {
			return nil, errors.New("no session and no initial header")
		}
		// AcceptX3DH bir martalik kalitni o'chiradi; qalbaki init uni yoqib yuborishi
		// mumkin (ma'lum cheklov, docs/SECURITY_STATUS.md ga qarang).
		sk, ad, err := protocol.AcceptX3DH(e.ID, e.Keys, *env.Init)
		if err != nil {
			return nil, err
		}
		sess = protocol.NewResponder(sk, ad, e.Keys.Signed)
		if ps, ok := e.Sessions.(PreKeySaver); ok {
			if err = ps.SavePreKeys(e.Keys); err != nil {
				return nil, err
			}
		}
	}
	pt, err := sess.Decrypt(env.Msg)
	if err != nil {
		return nil, err
	}
	rec.Init = nil // peer javob berdi: endi X3DH sarlavhasi kerak emas
	if rec.Session, err = sess.Marshal(); err != nil {
		return nil, err
	}
	if raw, err = json.Marshal(rec); err != nil {
		return nil, err
	}
	if err = e.Sessions.Save(key, raw); err != nil {
		return nil, err
	}
	return pt, nil
}

// AppMsg — ratchet ichida shifrlanadigan ilova xabari.
// Type "text": oddiy xabar; "sync": o'z boshqa qurilmamiz yuborgan xabarning nusxasi.
type AppMsg struct {
	Type  string `json:"type"`
	Group string `json:"group,omitempty"`
	Peer  string `json:"peer,omitempty"` // sync: suhbatdosh NOOR ID (shaxsiy chat)
	Text  string `json:"text"`
	TS    int64  `json:"ts"`

	From   string `json:"-"` // yuboruvchi NOOR ID (Hub bergan, sync uchun tekshirilgan)
	Device int64  `json:"-"`
}

func (e *Engine) syncToSelf(ctx context.Context, m AppMsg) error {
	m.Type = "sync"
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if _, err = e.fanout(ctx, e.SelfNoorID, m.Group, b, e.SelfDevice); err != nil && !errors.Is(err, errNoDevices) {
		return fmt.Errorf("delivered, but sync to own devices failed: %w", err)
	}
	return nil
}

// SendText shaxsiy chatga matn yuboradi va o'z boshqa qurilmalariga sync nusxasini beradi.
// Qaytgan son — qabul qiluvchining yetkazilgan qurilmalari soni.
func (e *Engine) SendText(ctx context.Context, to, text string) (int, error) {
	m := AppMsg{Type: "text", Text: text, TS: time.Now().Unix()}
	b, err := json.Marshal(m)
	if err != nil {
		return 0, err
	}
	n, err := e.fanout(ctx, to, "", b, 0)
	if err != nil {
		return 0, err
	}
	m.Peer = to
	return n, e.syncToSelf(ctx, m)
}

// SendGroupText har bir a'zoga (o'zimizdan tashqari) alohida shifrlab yuboradi.
// Qaytgan son — kamida bitta qurilmasiga yetkazilgan a'zolar soni.
func (e *Engine) SendGroupText(ctx context.Context, gid, text string) (int, error) {
	members, err := e.Hub.Members(ctx, gid)
	if err != nil {
		return 0, err
	}
	m := AppMsg{Type: "text", Group: gid, Text: text, TS: time.Now().Unix()}
	b, err := json.Marshal(m)
	if err != nil {
		return 0, err
	}
	delivered := 0
	var firstErr error
	for _, to := range members {
		if to == e.SelfNoorID {
			continue
		}
		if _, err := e.fanout(ctx, to, gid, b, 0); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", to, err)
			}
			continue
		}
		delivered++
	}
	if delivered == 0 && firstErr != nil {
		return 0, firstErr
	}
	if err = e.syncToSelf(ctx, m); err != nil {
		return delivered, err
	}
	return delivered, firstErr
}

// ReceiveApp konvertni ochadi va ilova xabarini tekshiradi:
// sync faqat o'z hisobimizdan, guruh identifikatori Hub metadata'si bilan mos bo'lishi shart.
func (e *Engine) ReceiveApp(in client.Inbound) (AppMsg, error) {
	pt, err := e.Receive(in)
	if err != nil {
		return AppMsg{}, err
	}
	var m AppMsg
	if err = json.Unmarshal(pt, &m); err != nil {
		return AppMsg{}, errors.New("malformed app message")
	}
	if m.Group != in.GroupID {
		return AppMsg{}, errors.New("group id mismatch between payload and hub metadata")
	}
	switch m.Type {
	case "text":
	case "sync":
		if in.SenderNoorID != e.SelfNoorID {
			return AppMsg{}, errors.New("sync message from another account rejected")
		}
	default:
		return AppMsg{}, errors.New("unknown message type")
	}
	m.From, m.Device = in.SenderNoorID, in.SenderDeviceID
	return m, nil
}
