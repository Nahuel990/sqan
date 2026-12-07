resource "google_compute_ssl_policy" "storefront" {
  name                      = "storefront"
  profile                   = "MODERN"
  min_tls_version           = "TLS_1_2"
  post_quantum_key_exchange = var.pq_mode
}
