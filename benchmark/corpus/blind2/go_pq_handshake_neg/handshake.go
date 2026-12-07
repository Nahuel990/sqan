// Package handshake sets up the inter-region replication link.
//
// The link used to negotiate X25519 alone; since v2.0 only the hybrid group
// is accepted and there is no classic fallback.
package handshake

import (
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/tls"
)

func ServerTLS(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates:     []tls.Certificate{cert},
	}
}

// AppLayerKey adds an ML-KEM layer inside TLS for data at rest on the replica.
func AppLayerKey(peerEncap []byte) (key, ct []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(peerEncap)
	if err != nil {
		return nil, nil, err
	}
	shared, ct := ek.Encapsulate()
	key, err = hkdf.Key(sha256.New, shared, nil, "replica-at-rest", 32)
	return key, ct, err
}
