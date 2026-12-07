package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	"example.com/authsvc/auth"
)

func main() {
	raw, err := os.ReadFile(os.Getenv("JWT_KEY_FILE"))
	if err != nil {
		panic(err)
	}
	block, _ := pem.Decode(raw)
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		panic(err)
	}
	tok, err := auth.Minter{Key: key}.Mint("svc-reporting")
	if err != nil {
		panic(err)
	}
	fmt.Println(tok)
}
