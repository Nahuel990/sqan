package token

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Sign(key, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(s, &key.PublicKey)
	if err != nil || c.Subject != "user-1" {
		t.Fatalf("got %v %v", c, err)
	}
}
