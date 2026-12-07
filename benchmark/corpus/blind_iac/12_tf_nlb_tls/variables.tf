variable "tls_policy" {
  type    = string
  default = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
}

variable "enable_legacy_port" {
  type    = bool
  default = false
}
