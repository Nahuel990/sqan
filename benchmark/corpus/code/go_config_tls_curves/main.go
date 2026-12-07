package main

import (
	"crypto/tls"
	"encoding/json"
	"log"
	"net/http"
	"os"
)

type tlsConf struct {
	Listen string   `json:"listen"`
	Cert   string   `json:"cert"`
	Key    string   `json:"key"`
	Curves []string `json:"curves"`
}

var curveByName = map[string]tls.CurveID{
	"X25519":         tls.X25519,
	"P256":           tls.CurveP256,
	"P384":           tls.CurveP384,
	"X25519MLKEM768": tls.X25519MLKEM768,
}

func main() {
	raw, err := os.ReadFile("tls.json")
	if err != nil {
		log.Fatal(err)
	}
	var c tlsConf
	if err := json.Unmarshal(raw, &c); err != nil {
		log.Fatal(err)
	}
	var prefs []tls.CurveID
	for _, n := range c.Curves {
		prefs = append(prefs, curveByName[n])
	}
	srv := &http.Server{Addr: c.Listen, TLSConfig: &tls.Config{CurvePreferences: prefs}}
	log.Fatal(srv.ListenAndServeTLS(c.Cert, c.Key))
}
