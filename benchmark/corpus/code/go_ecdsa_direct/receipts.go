package receipts

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
)

type Issuer struct {
	key *ecdsa.PrivateKey
}

func NewIssuer() (*Issuer, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Issuer{key: k}, nil
}

func (i *Issuer) Sign(receipt []byte) ([]byte, error) {
	h := sha256.Sum256(receipt)
	return ecdsa.SignASN1(rand.Reader, i.key, h[:])
}

func (i *Issuer) Verify(receipt, sig []byte) bool {
	h := sha256.Sum256(receipt)
	return ecdsa.VerifyASN1(&i.key.PublicKey, h[:], sig)
}
