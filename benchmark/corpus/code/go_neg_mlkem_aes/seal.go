package sealer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
)

// NewRecipient returns a decapsulation key; share dk.EncapsulationKey().Bytes().
func NewRecipient() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}

// Seal encrypts msg for the holder of the ML-KEM-768 encapsulation key ekBytes.
func Seal(ekBytes, msg []byte) (kemCT, nonce, body []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	key, kemCT := ek.Encapsulate()
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, nil, err
	}
	return kemCT, nonce, gcm.Seal(nil, nonce, msg, nil), nil
}
