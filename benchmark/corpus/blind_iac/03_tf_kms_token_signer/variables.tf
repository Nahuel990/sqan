variable "env" {
  type    = string
  default = "staging"
}

variable "token_key_spec" {
  description = "Key spec for the token signing key"
  type        = string
  default     = "ECC_NIST_P256"
}
