locals {
  service_keys = {
    gateway = "RSA"
    ledger  = "ECDSA"
  }
}

resource "tls_private_key" "svc" {
  for_each    = local.service_keys
  algorithm   = each.value
  rsa_bits    = 3072
  ecdsa_curve = "P256"
}

resource "tls_cert_request" "svc" {
  for_each        = local.service_keys
  private_key_pem = tls_private_key.svc[each.key].private_key_pem

  subject {
    common_name = "${each.key}.svc.internal"
  }
}
