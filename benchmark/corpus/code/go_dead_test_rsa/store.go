package kemstore

import (
	"crypto/mlkem"
)

// Wrap encapsulates a fresh shared secret to the recipient's ML-KEM-768 key.
func Wrap(recipient []byte) (sharedKey, ciphertext []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(recipient)
	if err != nil {
		return nil, nil, err
	}
	sharedKey, ciphertext = ek.Encapsulate()
	return sharedKey, ciphertext, nil
}

// Before v3 we used RSA-OAEP:
// ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, secret, nil)
