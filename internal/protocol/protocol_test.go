package protocol

import (
	"bytes"
	"testing"

	"noor/internal/identity"
)

type pair struct {
	alice, bob *Session
	aID, bID   *identity.Identity
	bKeys      *LocalPreKeys
	firstWire  []byte
	hdr        InitialHeader
}

func setup(t *testing.T, useOTK bool) *pair {
	t.Helper()
	a, _ := identity.Generate()
	b, _ := identity.Generate()
	keys, err := NewPreKeys(b, 1, 5)
	if err != nil {
		t.Fatal(err)
	}
	var otk uint32
	if useOTK {
		otk = 3
	}
	bundle, err := keys.Bundle(b, otk)
	if err != nil {
		t.Fatal(err)
	}
	sk, ad, hdr, err := InitiateX3DH(a, bundle)
	if err != nil {
		t.Fatal(err)
	}
	alice, err := NewInitiator(sk, ad, bundle.SignedPreKey)
	if err != nil {
		t.Fatal(err)
	}
	sk2, ad2, err := AcceptX3DH(b, keys, hdr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sk, sk2) || !bytes.Equal(ad, ad2) {
		t.Fatal("X3DH secrets/AD differ")
	}
	return &pair{alice, NewResponder(sk2, ad2, keys.Signed), a, b, keys, nil, hdr}
}

func mustEnc(t *testing.T, s *Session, m string) []byte {
	t.Helper()
	w, err := s.Encrypt([]byte(m))
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func mustDec(t *testing.T, s *Session, w []byte, want string) {
	t.Helper()
	got, err := s.Decrypt(w)
	if err != nil || string(got) != want {
		t.Fatalf("decrypt = %q, %v; want %q", got, err, want)
	}
}

func TestConversationBothDirections(t *testing.T) {
	for _, otk := range []bool{true, false} {
		p := setup(t, otk)
		mustDec(t, p.bob, mustEnc(t, p.alice, "hi bob"), "hi bob")
		mustDec(t, p.alice, mustEnc(t, p.bob, "hi alice"), "hi alice")
		for i := 0; i < 5; i++ {
			mustDec(t, p.bob, mustEnc(t, p.alice, "a"), "a")
			mustDec(t, p.bob, mustEnc(t, p.alice, "b"), "b")
			mustDec(t, p.alice, mustEnc(t, p.bob, "c"), "c")
		}
	}
}

func TestResponderCannotSendFirst(t *testing.T) {
	p := setup(t, true)
	if _, err := p.bob.Encrypt([]byte("x")); err != ErrNoSend {
		t.Fatalf("got %v", err)
	}
}

func TestOutOfOrderAndSkipped(t *testing.T) {
	p := setup(t, true)
	m := []string{"m0", "m1", "m2", "m3"}
	var w [][]byte
	for _, s := range m {
		w = append(w, mustEnc(t, p.alice, s))
	}
	mustDec(t, p.bob, w[2], "m2")
	mustDec(t, p.bob, w[0], "m0")
	mustDec(t, p.bob, w[3], "m3")
	mustDec(t, p.bob, w[1], "m1")
	// across a DH ratchet step
	r := mustEnc(t, p.bob, "reply")
	late := mustEnc(t, p.alice, "late")
	mustDec(t, p.alice, r, "reply")
	w2 := mustEnc(t, p.alice, "after ratchet")
	mustDec(t, p.bob, w2, "after ratchet")
	mustDec(t, p.bob, late, "late")
}

func TestReplayRejected(t *testing.T) {
	p := setup(t, true)
	w := mustEnc(t, p.alice, "once")
	mustDec(t, p.bob, w, "once")
	if _, err := p.bob.Decrypt(w); err == nil {
		t.Fatal("replayed message accepted")
	}
	mustDec(t, p.bob, mustEnc(t, p.alice, "next"), "next")
}

func TestTamperRejectedAndStateKept(t *testing.T) {
	p := setup(t, true)
	w := mustEnc(t, p.alice, "secret")
	for _, i := range []int{0, 33, 37, 41, len(w) - 1} {
		bad := append([]byte{}, w...)
		bad[i] ^= 1
		if _, err := p.bob.Decrypt(bad); err == nil {
			t.Fatalf("tampered byte %d accepted", i)
		}
	}
	mustDec(t, p.bob, w, "secret") // genuine message still works after forgeries
	if _, err := p.bob.Decrypt(w[:10]); err == nil {
		t.Fatal("truncated message accepted")
	}
}

func TestWrongSessionCannotDecrypt(t *testing.T) {
	p, q := setup(t, true), setup(t, true)
	if _, err := q.bob.Decrypt(mustEnc(t, p.alice, "x")); err == nil {
		t.Fatal("decrypted with unrelated session")
	}
}

func TestSkipLimit(t *testing.T) {
	p := setup(t, true)
	var last []byte
	for i := 0; i <= MaxSkip+1; i++ {
		last = mustEnc(t, p.alice, "x")
	}
	if _, err := p.bob.Decrypt(last); err != ErrTooMany {
		t.Fatalf("got %v, want ErrTooMany", err)
	}
}

func TestBundleVerification(t *testing.T) {
	a, _ := identity.Generate()
	b, _ := identity.Generate()
	keys, _ := NewPreKeys(b, 1, 2)
	good, _ := keys.Bundle(b, 1)
	if err := good.Verify(); err != nil {
		t.Fatal(err)
	}
	evil, _ := identity.Generate()
	forged := good
	forged.IdentitySign = evil.SigningPublic
	if _, _, _, err := InitiateX3DH(a, forged); err == nil {
		t.Fatal("bundle with foreign identity key accepted")
	}
	swapped := good
	other, _ := NewPreKeys(b, 1, 1)
	swapped.SignedPreKey = other.Signed.PublicKey().Bytes()
	if err := swapped.Verify(); err == nil {
		t.Fatal("swapped signed prekey accepted")
	}
}

func TestOneTimePreKeyConsumed(t *testing.T) {
	p := setup(t, true)
	if _, ok := p.bKeys.OneTime[3]; ok {
		t.Fatal("one-time prekey not deleted after use")
	}
	if _, _, err := AcceptX3DH(p.bID, p.bKeys, p.hdr); err == nil {
		t.Fatal("replayed initial message accepted")
	}
}

func TestSerializationRoundTrip(t *testing.T) {
	p := setup(t, true)
	mustDec(t, p.bob, mustEnc(t, p.alice, "1"), "1")
	mustDec(t, p.alice, mustEnc(t, p.bob, "2"), "2")
	skip1 := mustEnc(t, p.alice, "s1")
	mustDec(t, p.bob, mustEnc(t, p.alice, "s2"), "s2")
	for _, s := range []**Session{&p.alice, &p.bob} {
		b, err := (*s).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if *s, err = UnmarshalSession(b); err != nil {
			t.Fatal(err)
		}
	}
	mustDec(t, p.bob, skip1, "s1") // skipped key survived serialization
	mustDec(t, p.alice, mustEnc(t, p.bob, "3"), "3")
	mustDec(t, p.bob, mustEnc(t, p.alice, "4"), "4")
}

func TestCiphertextHidesPlaintext(t *testing.T) {
	p := setup(t, true)
	w := mustEnc(t, p.alice, "super secret plaintext")
	if bytes.Contains(w, []byte("secret")) {
		t.Fatal("plaintext visible in wire message")
	}
}

func FuzzDecrypt(f *testing.F) {
	f.Add(make([]byte, 80))
	f.Fuzz(func(t *testing.T, wire []byte) {
		p := setup(t, true)
		_, _ = p.bob.Decrypt(wire) // must never panic
	})
}
