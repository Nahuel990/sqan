resource "aws_kms_key" "license" {
  description              = "License file signing"
  customer_master_key_spec = var.license_key_spec
  key_usage                = var.license_key_usage
}
