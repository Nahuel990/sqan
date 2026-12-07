package main

import (
	"crypto/tls"
	"log"
	"net/http"
	"os"

	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	}
}

func main() {
	certFile := envOr("TLS_CERT", "certs/server.crt")
	keyFile := envOr("TLS_KEY", "certs/server.key")
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	srv := &http.Server{Addr: ":9443", Handler: mux, TLSConfig: tlsConfig()}
	log.Fatal(srv.ListenAndServeTLS(certFile, keyFile))
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
