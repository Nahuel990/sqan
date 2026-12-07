resource "aws_kms_key" "token_signing" {
  description              = "Signs session tokens"
  customer_master_key_spec = var.token_signing_key_spec
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "data" {
  description              = "Envelope key for S3 objects"
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
  enable_key_rotation      = true
}

resource "google_kms_key_ring" "docs" {
  name     = "docs"
  location = "europe-west1"
}

resource "google_kms_crypto_key" "doc_signing" {
  name     = "doc-signing"
  key_ring = google_kms_key_ring.docs.id
  purpose  = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "RSA_SIGN_PSS_3072_SHA256"
  }
}

resource "azurerm_key_vault_key" "webhook" {
  name         = "webhook-signing"
  key_vault_id = var.key_vault_id
  key_type     = "EC"
  curve        = "P-256"
  key_opts     = ["sign", "verify"]
}

resource "tls_private_key" "bastion_host" {
  algorithm = "ED25519"
}
