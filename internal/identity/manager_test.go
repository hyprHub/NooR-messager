package identity

import (
	"testing"
)

func TestDeviceCertificateAndRevocation(t *testing.T) {
	user, err := Generate()
	if err != nil {
		t.Fatalf("generate user: %v", err)
	}
	userID := DeriveNoorID(user.SigningPublic)

	dev, err := Generate()
	if err != nil {
		t.Fatalf("generate device: %v", err)
	}
	cert, err := AuthorizeDevice(userID, user.SigningPrivate, user.SigningPublic, dev.SigningPublic, dev.ExchangePublic.Bytes(), "laptop")
	if err != nil {
		t.Fatalf("authorize device: %v", err)
	}
	if err := VerifyDeviceCertificate(cert); err != nil {
		t.Fatalf("verify cert: %v", err)
	}

	// Tamper with device name -> must fail
	tampered := *cert
	tampered.DeviceName = "evil-laptop"
	if err := VerifyDeviceCertificate(&tampered); err == nil {
		t.Fatal("expected tampered certificate to fail verification")
	}

	// Forged by another user -> must fail
	other, _ := Generate()
	forged, err := AuthorizeDevice(userID, other.SigningPrivate, user.SigningPublic, dev.SigningPublic, dev.ExchangePublic.Bytes(), "laptop")
	if err != nil {
		t.Fatalf("forged sign: %v", err)
	}
	if err := VerifyDeviceCertificate(forged); err == nil {
		t.Fatal("expected forged certificate to fail verification")
	}

	// Revocation
	rev, err := RevokeDevice(userID, user.SigningPrivate, user.SigningPublic, cert.DeviceID, "lost")
	if err != nil {
		t.Fatalf("revoke device: %v", err)
	}
	if err := VerifyDeviceRevocation(rev); err != nil {
		t.Fatalf("verify revocation: %v", err)
	}
}

func TestRotateExchangeKey(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	oldPub := append([]byte(nil), id.ExchangePublic.Bytes()...)
	if err := id.RotateExchangeKey(); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if string(oldPub) == string(id.ExchangePublic.Bytes()) {
		t.Fatal("expected new exchange public key after rotation")
	}
}
