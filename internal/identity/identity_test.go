package identity

import "testing"

func TestGenerate(t *testing.T) {
	i, e := Generate()
	if e != nil {
		t.Fatal(e)
	}
	if len(i.Fingerprint()) != 64 {
		t.Fatal("invalid fingerprint")
	}
}
