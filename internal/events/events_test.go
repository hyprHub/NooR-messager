package events

import (
	"testing"
	"time"

	"noor/internal/identity"
)

func TestEnvelopeSealVerifyOpenAndTamper(t *testing.T) {
	aliceUser, _ := identity.Generate()
	aliceDev, _ := identity.Generate()
	aliceID := identity.DeriveNoorID(aliceUser.SigningPublic)
	cert, err := identity.AuthorizeDevice(aliceID, aliceUser.SigningPrivate, aliceUser.SigningPublic, aliceDev.SigningPublic, aliceDev.ExchangePublic.Bytes(), "alice-laptop")
	if err != nil {
		t.Fatal(err)
	}

	bobUser, _ := identity.Generate()
	bobID := identity.DeriveNoorID(bobUser.SigningPublic)

	env, err := SealEnvelope(
		"msg-1", aliceID, cert.DeviceID, bobID,
		aliceDev.SigningPrivate, aliceDev.SigningPublic, cert,
		bobUser.ExchangePublic, []byte("hello encrypted P2P"), time.Hour,
	)
	if err != nil {
		t.Fatalf("seal envelope: %v", err)
	}

	plain, err := OpenEnvelope(env, bobUser.ExchangePrivate, time.Now())
	if err != nil {
		t.Fatalf("open envelope: %v", err)
	}
	if string(plain) != "hello encrypted P2P" {
		t.Fatalf("got %q, want %q", string(plain), "hello encrypted P2P")
	}

	// Relay cannot decrypt without bob's private key
	eve, _ := identity.Generate()
	if _, err := OpenEnvelope(env, eve.ExchangePrivate, time.Now()); err == nil {
		t.Fatal("expected unrelated key to fail decryption")
	}

	// Tampered ciphertext must fail verification
	tampered := *env
	tampered.Ciphertext = append([]byte(nil), env.Ciphertext...)
	tampered.Ciphertext[0] ^= 0xff
	if err := VerifyEnvelope(&tampered, time.Now(), 4); err == nil {
		t.Fatal("expected tampered envelope signature to fail")
	}

	// Expired envelope must fail
	if err := VerifyEnvelope(env, time.Now().Add(2*time.Hour), 4); err == nil {
		t.Fatal("expected expired envelope to fail")
	}
}

func TestEventSignAndVerify(t *testing.T) {
	dev, _ := identity.Generate()
	ev := &Event{
		EventID:           "ev-1",
		ConversationID:    "conv-1",
		AuthorID:          "NOOR-alice",
		DeviceID:          identity.DeriveDeviceID(dev.SigningPublic),
		DeviceSeq:         1,
		LamportTS:         1,
		WallTS:            time.Now().Unix(),
		Type:              TypeMessageCreated,
		PayloadNonce:      []byte("nonce"),
		PayloadCiphertext: []byte("cipher"),
		ProtocolVersion:   ProtocolVersion,
	}
	if err := ev.Sign(dev.SigningPrivate); err != nil {
		t.Fatal(err)
	}
	if err := ev.Verify(dev.SigningPublic); err != nil {
		t.Fatalf("verify: %v", err)
	}
	ev.DeviceSeq = 2
	if err := ev.Verify(dev.SigningPublic); err == nil {
		t.Fatal("expected modified event to fail verification")
	}
}
