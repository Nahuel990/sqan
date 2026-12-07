package token

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Signer mints short-lived service tokens.
type Signer struct {
	key    *ecdsa.PrivateKey
	issuer string
}

// NewSigner creates a signer with a fresh in-memory key; keys rotate on every deploy.
func NewSigner(issuer string) (*Signer, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Signer{key: k, issuer: issuer}, nil
}

func (s *Signer) Mint(subject string, ttl time.Duration) (string, error) {
	claims := jwt.RegisteredClaims{
		Issuer:    s.issuer,
		Subject:   subject,
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(ttl)),
	}
	return jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(s.key)
}

func (s *Signer) PublicKey() *ecdsa.PublicKey { return &s.key.PublicKey }
