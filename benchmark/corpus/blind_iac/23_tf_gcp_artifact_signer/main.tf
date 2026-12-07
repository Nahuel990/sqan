resource "google_kms_crypto_key" "artifact_signer" {
  name     = "artifact-signer"
  key_ring = var.key_ring_id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm = var.signer_algorithm
  }
}

variable "key_ring_id" {
  type = string
}
