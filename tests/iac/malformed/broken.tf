resource "aws_kms_key" "x" {
  customer_master_key_spec = "RSA_2048
  count = (((
