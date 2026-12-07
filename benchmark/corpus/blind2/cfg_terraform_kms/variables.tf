variable "token_signing_key_spec" {
  description = "KMS key spec for the token signing key"
  type        = string
  default     = "ECC_NIST_P384"
}

variable "key_vault_id" {
  type = string
}
