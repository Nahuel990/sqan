resource "tls_private_key" "this" {
  algorithm = var.algorithm
}

output "public_key_openssh" {
  value = tls_private_key.this.public_key_openssh
}
