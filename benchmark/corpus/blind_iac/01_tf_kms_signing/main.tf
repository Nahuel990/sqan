provider "aws" {
  region = "eu-west-1"
}

resource "aws_kms_key" "release_signing" {
  description              = "Signs release manifests"
  customer_master_key_spec = "RSA_3072"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 14
}

resource "aws_kms_key" "bucket" {
  description             = "S3 bucket encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}
