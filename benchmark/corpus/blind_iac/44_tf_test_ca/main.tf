variable "create_test_ca" {
  type    = bool
  default = false
}

resource "tls_private_key" "test_ca" {
  count     = var.create_test_ca ? 1 : 0
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "aws_kms_key" "events" {
  description = "Event bus encryption"
  key_usage   = "ENCRYPT_DECRYPT"
}
