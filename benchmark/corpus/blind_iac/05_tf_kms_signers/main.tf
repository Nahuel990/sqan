variable "enable_legacy_signer" {
  type    = bool
  default = false
}

resource "aws_kms_key" "legacy_signer" {
  count                    = var.enable_legacy_signer ? 1 : 0
  description              = "Legacy document signer"
  customer_master_key_spec = "ECC_NIST_P384"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "doc_signer" {
  description              = "Document signer"
  customer_master_key_spec = "ECC_NIST_EDWARDS25519"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "archive" {
  count                    = 0
  description              = "Archive signer (retired)"
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
}
