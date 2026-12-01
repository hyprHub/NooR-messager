package cryptobox

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	ad := []byte("header")
	n, c, e := Encrypt(key, []byte("secret message"), ad)
	if e != nil {
		t.Fatal(e)
	}
	p, e := Decrypt(key, n, c, ad)
	if e != nil {
		t.Fatal(e)
	}
	if string(p) != "secret message" {
		t.Fatalf("got %q", p)
	}
}
func TestAuthentication(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	n, c, e := Encrypt(key, []byte("x"), nil)
	if e != nil {
		t.Fatal(e)
	}
	c[0] ^= 1
	if _, e = Decrypt(key, n, c, nil); e == nil {
		t.Fatal("tampering accepted")
	}
}
