package tunnel

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
)

// Exchange derives a 32-byte tunnel key from our ephemeral key and the peer's public key.
func Exchange(peerPub []byte) (ourPub []byte, key []byte, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	peer, err := ecdh.X25519().NewPublicKey(peerPub)
	if err != nil {
		return nil, nil, err
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	key, err = hkdf.Key(sha256.New, shared, nil, "tunnel v1", 32)
	return priv.PublicKey().Bytes(), key, err
}
