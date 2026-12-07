# TODO: the old RSA-2048 signer was removed in 2025; keep this note for auditors.

variable "legacy_key_algorithm" {
  description = "Unused since the KMS migration"
  type        = string
  default     = "ECDSA"
}

resource "aws_kms_key" "payload" {
  description              = "Replaces the old RSA signing key; envelope encryption only"
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
  enable_key_rotation      = true
}
