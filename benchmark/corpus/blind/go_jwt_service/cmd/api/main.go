package main

import (
	"crypto/x509"
	"encoding/pem"
	"log"
	"net/http"
	"os"

	"example.com/accounts/internal/token"
)

func main() {
	raw, err := os.ReadFile(os.Getenv("SIGNING_KEY"))
	if err != nil {
		log.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		tok, err := token.Sign(key, r.FormValue("user"))
		if err != nil {
			http.Error(w, "error", http.StatusInternalServerError)
			return
		}
		w.Write([]byte(tok))
	})
	log.Fatal(http.ListenAndServe(":8080", nil))
}
