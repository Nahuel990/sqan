package main

import (
	"log"
	"net/http"
	"time"

	"github.com/example/orders/internal/token"
)

func main() {
	signer, err := token.NewSigner("orders-api")
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/internal/token", func(w http.ResponseWriter, r *http.Request) {
		t, err := signer.Mint(r.Header.Get("X-Service"), 5*time.Minute)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Write([]byte(t))
	})
	log.Fatal(http.ListenAndServe(":8081", nil))
}
