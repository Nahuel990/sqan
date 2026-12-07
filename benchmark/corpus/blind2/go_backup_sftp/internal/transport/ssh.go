package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// AgentKey returns the agent identity, creating one on first start.
func AgentKey(path string) (ssh.Signer, error) {
	if b, err := os.ReadFile(path); err == nil {
		return ssh.ParsePrivateKey(b)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pem, err := ssh.MarshalPrivateKey(priv, "backup-agent")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.Bytes, 0o600); err != nil {
		return nil, fmt.Errorf("write key: %w", err)
	}
	return ssh.NewSignerFromKey(priv)
}

func ClientConfig(user string, signer ssh.Signer, knownHostsFile string) (*ssh.ClientConfig, error) {
	cb, err := knownhosts.New(knownHostsFile)
	if err != nil {
		return nil, err
	}
	return &ssh.ClientConfig{
		User:              user,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   cb,
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoRSASHA256},
	}, nil
}
