package identity

import "testing"

func TestRegisterProof(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	sig := id.SignRegister("Alice_1", "laptop")
	sp, xp := id.SigningPublic, id.ExchangePublic.Bytes()
	if !VerifyRegister(sp, xp, "alice_1", "laptop", sig) {
		t.Fatal("valid proof rejected (username must be case-insensitive)")
	}
	if VerifyRegister(sp, xp, "alice_1", "phone", sig) || VerifyRegister(sp, xp, "bob", "laptop", sig) {
		t.Fatal("proof accepted for different device name or user")
	}
	other, _ := Generate()
	if VerifyRegister(sp, other.ExchangePublic.Bytes(), "alice_1", "laptop", sig) {
		t.Fatal("proof accepted for swapped exchange key")
	}
	if VerifyRegister(sp[:10], xp, "alice_1", "laptop", sig) {
		t.Fatal("short key accepted")
	}
}

func TestLoginProofNotInterchangeable(t *testing.T) {
	id, _ := Generate()
	sp, xp := id.SigningPublic, id.ExchangePublic.Bytes()
	sig := id.SignLogin("alice_1", 1000)
	if !VerifyLogin(sp, xp, "alice_1", 1000, sig) {
		t.Fatal("valid login proof rejected")
	}
	if VerifyLogin(sp, xp, "alice_1", 1001, sig) {
		t.Fatal("login proof accepted for another timestamp")
	}
	if VerifyRegister(sp, xp, "alice_1", "1000", sig) {
		t.Fatal("login proof reused as register proof")
	}
}
