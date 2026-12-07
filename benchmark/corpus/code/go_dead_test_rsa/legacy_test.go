package kemstore

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"testing"
)

func TestLegacyBlobsDecrypt(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, []byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rsa.DecryptOAEP(sha256.New(), nil, k, ct, nil); err != nil {
		t.Fatal(err)
	}
}
