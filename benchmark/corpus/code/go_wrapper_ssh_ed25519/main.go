package main

import (
	"log"

	"golang.org/x/crypto/ssh"

	"example.com/bastion/internal/sshkey"
)

func main() {
	signer, err := sshkey.NewHostSigner()
	if err != nil {
		log.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: false}
	cfg.AddHostKey(signer)
	log.Printf("host key %s", ssh.FingerprintSHA256(signer.PublicKey()))
}
