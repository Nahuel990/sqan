variable "spec" {
  type    = string
  default = "SYMMETRIC_DEFAULT"
}

resource "aws_kms_key" "this" {
  customer_master_key_spec = var.spec
}
