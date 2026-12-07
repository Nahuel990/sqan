variable "jwt_key_spec" {
  type    = string
  default = "RSA_4096"
}

resource "tls_private_key" "bastion" {
  algorithm = "ED25519"
}

resource "aws_key_pair" "bastion" {
  key_name   = "bastion"
  public_key = tls_private_key.bastion.public_key_openssh
}

resource "aws_kms_key" "release_signing" {
  description              = "release artifact signing"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P384"
}

resource "aws_kms_key" "jwt" {
  description              = "id token signing"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = var.jwt_key_spec
}

resource "aws_kms_key" "data" {
  description              = "s3 data at rest"
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
  enable_key_rotation      = true
}

resource "aws_acm_certificate" "api" {
  domain_name       = "api.example.com"
  validation_method = "DNS"
  key_algorithm     = "RSA_2048"
}
