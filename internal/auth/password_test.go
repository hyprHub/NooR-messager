package auth

import "testing"

func TestPasswordHashVerify(t *testing.T) {
	h, e := HashPassword("correct-horse-battery-staple")
	if e != nil {
		t.Fatal(e)
	}
	if !VerifyPassword(h, "correct-horse-battery-staple") {
		t.Fatal("password should verify")
	}
	if VerifyPassword(h, "wrong-password") {
		t.Fatal("wrong password verified")
	}
}
func TestPasswordMinimum(t *testing.T) {
	if _, e := HashPassword("short"); e == nil {
		t.Fatal("expected minimum length error")
	}
}
