package messaging

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"noor/internal/client"
	"noor/internal/database"
	"noor/internal/identity"
	"noor/internal/protocol"
	"noor/internal/server"
)

const pass = "correct-horse-battery"

var ctx = context.Background()

type peer struct {
	e  *Engine
	c  *client.Client
	s  client.Session
	id *identity.Identity
}

func newHub(t *testing.T) *httptest.Server {
	t.Helper()
	db, err := database.Open(filepath.Join(t.TempDir(), "hub.sqlite"), 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err = db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer((&server.Server{DB: db}).Handler())
	t.Cleanup(ts.Close)
	return ts
}

func setupEngine(t *testing.T, c *client.Client, id *identity.Identity, s client.Session) *peer {
	t.Helper()
	keys, err := protocol.NewPreKeys(id, 1, 5)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.PutPreKeys(ctx, keys, []uint32{1, 2, 3, 4, 5}); err != nil {
		t.Fatal(err)
	}
	e := &Engine{ID: id, Keys: keys, Hub: c, Sessions: &MemStore{}, SelfNoorID: s.NoorID, SelfDevice: s.DeviceID}
	return &peer{e: e, c: c, s: s, id: id}
}

func addPeer(t *testing.T, ts *httptest.Server, user string) *peer {
	t.Helper()
	id, _ := identity.Generate()
	c, err := client.New(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.Register(ctx, id, user, pass, user, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	return setupEngine(t, c, id, s)
}

func befriend(t *testing.T, a, b *peer) {
	t.Helper()
	if _, err := a.c.ContactRequest(ctx, b.s.NoorID); err != nil {
		t.Fatal(err)
	}
	if err := b.c.ContactRespond(ctx, a.s.NoorID, true); err != nil {
		t.Fatal(err)
	}
}

// drain: qurilma navbatini o'qiydi, ochadi va ack qiladi.
func drain(t *testing.T, p *peer) []AppMsg {
	t.Helper()
	in, err := p.c.Fetch(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []AppMsg
	var ids []int64
	for _, m := range in {
		am, err := p.e.ReceiveApp(m)
		if err != nil {
			t.Fatalf("receive: %v", err)
		}
		out = append(out, am)
		ids = append(ids, m.ID)
	}
	if len(ids) > 0 {
		if err = p.c.Ack(ctx, ids); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func TestE2EThroughHub(t *testing.T) {
	ts := newHub(t)
	alice, bob := addPeer(t, ts, "alice_01"), addPeer(t, ts, "bob_0002")
	// Kontaktsiz xabar rad etiladi.
	if _, err := alice.e.SendText(ctx, bob.s.NoorID, "salom"); err == nil {
		t.Fatal("message to non-contact allowed")
	}
	befriend(t, alice, bob)
	cs, err := alice.c.Contacts(ctx)
	if err != nil || len(cs) != 1 || cs[0].Status != "accepted" {
		t.Fatalf("contacts: %+v %v", cs, err)
	}
	if n, err := alice.e.SendText(ctx, bob.s.NoorID, "salom Bob"); err != nil || n != 1 {
		t.Fatalf("send n=%d err=%v", n, err)
	}
	msgs := drain(t, bob)
	if len(msgs) != 1 || msgs[0].Text != "salom Bob" || msgs[0].From != alice.s.NoorID {
		t.Fatalf("got %+v", msgs)
	}
	if left, _ := bob.c.Fetch(ctx, 0); len(left) != 0 {
		t.Fatal("queue not empty after ack")
	}
	d1, _ := alice.c.Send(ctx, bob.s.NoorID, bob.s.DeviceID, "same-msg-id-1", "", []byte("x"))
	d2, _ := alice.c.Send(ctx, bob.s.NoorID, bob.s.DeviceID, "same-msg-id-1", "", []byte("x"))
	if d1 || !d2 {
		t.Fatalf("duplicate flags: %v %v", d1, d2)
	}
	bad, _ := protocol.NewPreKeys(bob.id, 9, 0)
	bad.SignedSig[0] ^= 1
	if err = bob.c.PutPreKeys(ctx, bad, nil); err == nil {
		t.Fatal("bad prekey signature accepted")
	}
	anon, _ := client.New(ts.URL)
	if _, err = anon.Fetch(ctx, 0); err == nil {
		t.Fatal("anonymous fetch allowed")
	}
}

func TestBlock(t *testing.T) {
	ts := newHub(t)
	alice, bob := addPeer(t, ts, "alice_01"), addPeer(t, ts, "bob_0002")
	befriend(t, alice, bob)
	if err := bob.c.ContactBlock(ctx, alice.s.NoorID); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.e.SendText(ctx, bob.s.NoorID, "hoy"); err == nil {
		t.Fatal("blocked user could message")
	}
	if _, err := alice.c.ContactRequest(ctx, bob.s.NoorID); err != nil {
		t.Fatal(err) // jimgina qabul qilinadi, lekin hech narsa o'zgarmaydi
	}
	if cs, _ := bob.c.Contacts(ctx); len(cs) != 1 || cs[0].Status != "blocked" {
		t.Fatalf("bob contacts: %+v", cs)
	}
}

func TestGroups(t *testing.T) {
	ts := newHub(t)
	a, b, c := addPeer(t, ts, "alice_01"), addPeer(t, ts, "bob_0002"), addPeer(t, ts, "carol_03")
	befriend(t, a, b)
	befriend(t, a, c)
	gid, err := a.c.CreateGroup(ctx, "Jamoa", []string{b.s.NoorID, c.s.NoorID})
	if err != nil {
		t.Fatal(err)
	}
	// Bob va Carol kontakt emas, lekin guruh ichida yoza oladi.
	if n, err := b.e.SendGroupText(ctx, gid, "hammaga salom"); err != nil || n != 2 {
		t.Fatalf("group send n=%d err=%v", n, err)
	}
	for _, p := range []*peer{a, c} {
		m := drain(t, p)
		if len(m) != 1 || m[0].Group != gid || m[0].From != b.s.NoorID {
			t.Fatalf("group recv: %+v", m)
		}
	}
	// Guruh identifikatorisiz shaxsiy xabar kontaktsiz rad etiladi.
	if _, err = b.e.SendText(ctx, c.s.NoorID, "yashirin"); err == nil {
		t.Fatal("private message between non-contacts allowed")
	}
	// Oddiy a'zo a'zo qo'sha olmaydi; admin chiqarsa epoch oshadi.
	if err = b.c.GroupAddMember(ctx, gid, c.s.NoorID); err == nil {
		t.Fatal("non-admin added member")
	}
	g0, _ := a.c.GroupInfo(ctx, gid)
	if err = a.c.GroupRemoveMember(ctx, gid, c.s.NoorID); err != nil {
		t.Fatal(err)
	}
	if g1, _ := a.c.GroupInfo(ctx, gid); g1.Epoch <= g0.Epoch || len(g1.Members) != 2 {
		t.Fatalf("epoch/members: %+v -> %+v", g0, g1)
	}
	if n, err := a.e.SendGroupText(ctx, gid, "Carolsiz"); err != nil || n != 1 {
		t.Fatalf("after removal n=%d err=%v", n, err)
	}
	if got := drain(t, c); len(got) != 0 {
		t.Fatalf("removed member received %+v", got)
	}
	if _, err = c.e.SendGroupText(ctx, gid, "hali shu yerdaman"); err == nil {
		t.Fatal("removed member could send")
	}
	// Oxirgi admin chiqib keta olmaydi, avval boshqani tayinlash kerak.
	if err = a.c.GroupRemoveMember(ctx, gid, a.s.NoorID); err == nil {
		t.Fatal("last admin left")
	}
	if err = a.c.GroupPromote(ctx, gid, b.s.NoorID); err != nil {
		t.Fatal(err)
	}
	if err = a.c.GroupRemoveMember(ctx, gid, a.s.NoorID); err != nil {
		t.Fatal(err)
	}
}

func TestMultiDevice(t *testing.T) {
	ts := newHub(t)
	a, b := addPeer(t, ts, "alice_01"), addPeer(t, ts, "bob_0002")
	befriend(t, a, b)

	// Ikkinchi qurilma: parol to'g'ri, lekin tasdiqlanmaguncha cheklangan.
	id2, _ := identity.Generate()
	c2, _ := client.New(ts.URL)
	s2, err := c2.Login(ctx, id2, "alice_01", pass, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c2.Fetch(ctx, 0); err == nil {
		t.Fatal("unapproved device could fetch")
	}
	if _, err = c2.Bundles(ctx, b.s.NoorID); err == nil {
		t.Fatal("unapproved device could fetch prekeys")
	}
	if err = c2.ApproveDevice(ctx, s2.DeviceID); err == nil {
		t.Fatal("unapproved device approved itself")
	}
	// Tasdiqlanmagan qurilmaga Bob xabar yubora olmaydi (bundle yo'q).
	if n, err := b.e.SendText(ctx, a.s.NoorID, "1"); err != nil || n != 1 {
		t.Fatalf("pre-approval n=%d err=%v", n, err)
	}
	drain(t, a)
	if err = a.c.ApproveDevice(ctx, s2.DeviceID); err != nil {
		t.Fatal(err)
	}
	a2 := setupEngine(t, c2, id2, s2)

	// Bob -> Alice: ikkala qurilmaga boradi.
	if n, err := b.e.SendText(ctx, a.s.NoorID, "ikkalangizga"); err != nil || n != 2 {
		t.Fatalf("fanout n=%d err=%v", n, err)
	}
	for _, p := range []*peer{a, a2} {
		if m := drain(t, p); len(m) != 1 || m[0].Text != "ikkalangizga" || m[0].Type != "text" {
			t.Fatalf("recv: %+v", m)
		}
	}
	// Alice(1) -> Bob: Bob oladi, Alice(2) sync nusxasini oladi.
	if n, err := a.e.SendText(ctx, b.s.NoorID, "javob"); err != nil || n != 1 {
		t.Fatalf("send n=%d err=%v", n, err)
	}
	if m := drain(t, b); len(m) != 1 || m[0].Type != "text" {
		t.Fatalf("bob: %+v", m)
	}
	m := drain(t, a2)
	if len(m) != 1 || m[0].Type != "sync" || m[0].Peer != b.s.NoorID || m[0].Text != "javob" {
		t.Fatalf("sync: %+v", m)
	}
	// Bob soxta sync yubora olmaydi: ReceiveApp rad etadi.
	if _, err = b.e.Send(ctx, a.s.NoorID, []byte(`{"type":"sync","peer":"NOOR-000002","text":"soxta","ts":1}`)); err != nil {
		t.Fatal(err)
	}
	in, _ := a.c.Fetch(ctx, 0)
	if len(in) != 1 {
		t.Fatalf("forged inbox: %d", len(in))
	}
	if _, err = a.e.ReceiveApp(in[0]); err == nil {
		t.Fatal("forged sync from another account accepted")
	}
	_ = a.c.Ack(ctx, []int64{in[0].ID})
	if in2, _ := a2.c.Fetch(ctx, 0); len(in2) == 1 {
		if _, err = a2.e.ReceiveApp(in2[0]); err == nil {
			t.Fatal("forged sync accepted on second device")
		}
		_ = a2.c.Ack(ctx, []int64{in2[0].ID})
	}
	devs, _ := a.c.Devices(ctx)
	if len(devs) != 2 || !devs[1].Approved {
		t.Fatalf("devices: %+v", devs)
	}
	// Bekor qilish: yangi xabar faqat 1-qurilmaga boradi, 2-qurilma kira olmaydi.
	if err = a.c.RevokeDevice(ctx, s2.DeviceID); err != nil {
		t.Fatal(err)
	}
	if n, err := b.e.SendText(ctx, a.s.NoorID, "endi bittaga"); err != nil || n != 1 {
		t.Fatalf("after revoke n=%d err=%v", n, err)
	}
	if _, err = c2.Fetch(ctx, 0); err == nil {
		t.Fatal("revoked device still has access")
	}
	if err = a.c.RevokeDevice(ctx, a.s.DeviceID); err == nil {
		t.Fatal("last active device revoked")
	}
}
