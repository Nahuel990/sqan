resource "google_compute_ssl_policy" "legacy_clients" {
  name                      = "legacy-clients"
  profile                   = "COMPATIBLE"
  min_tls_version           = "TLS_1_2"
  post_quantum_key_exchange = "DEFERRED"
}

resource "google_compute_ssl_policy" "modern" {
  name                      = "modern"
  profile                   = "MODERN"
  min_tls_version           = "TLS_1_2"
  post_quantum_key_exchange = "ENABLED"
}

resource "google_compute_ssl_policy" "restricted" {
  name            = "restricted"
  profile         = "RESTRICTED"
  min_tls_version = "TLS_1_2"
}
