package main

import (
	"crypto/mlkem"
	"crypto/sha256"
	"fmt"
)

// Replaces the old ECDH P-256 exchange used by tunnel v1.
func handshake() ([]byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	shared, ct := dk.EncapsulationKey().Encapsulate()
	got, err := dk.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	if string(got) != string(shared) {
		return nil, fmt.Errorf("mismatch")
	}
	sum := sha256.Sum256(shared)
	return sum[:], nil
}

func main() {
	k, err := handshake()
	if err != nil {
		panic(err)
	}
	fmt.Printf("session id %x\n", k[:8])
}
