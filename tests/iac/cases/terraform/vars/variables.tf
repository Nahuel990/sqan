variable "key_spec" {
  type    = string
  default = "RSA_3072"
}

variable "tls_policy" {
  type    = string
  default = "ELBSecurityPolicy-2016-08"
}

variable "legacy_enabled" {
  type    = bool
  default = false
}

variable "ca_key_spec" {
  type = string
}
