locals {
  key_algorithm = "ED25519"
  settings = {
    curve = "ECDSA"
  }
}

resource "aws_kms_key" "app" {
  customer_master_key_spec = var.key_spec
}

resource "aws_lb_listener" "api" {
  load_balancer_arn = "arn"
  protocol          = "HTTPS"
  ssl_policy        = var.tls_policy
}

resource "tls_private_key" "bot" {
  algorithm = local.key_algorithm
}

resource "tls_private_key" "svc" {
  algorithm = local.settings.curve
}

resource "aws_kms_key" "legacy" {
  count                    = var.legacy_enabled ? 1 : 0
  customer_master_key_spec = "RSA_2048"
}

resource "aws_kms_key" "ca" {
  customer_master_key_spec = var.ca_key_spec
}

resource "aws_kms_key" "interp" {
  customer_master_key_spec = "ECC_NIST_${var.curve_size}"
}

resource "aws_kms_key" "app_replica" {
  customer_master_key_spec = var.key_spec
}

resource "aws_iam_server_certificate" "web" {
  name             = "web"
  certificate_body = file("${path.module}/server-cert.pem")
  private_key      = file("${path.module}/missing-key.pem")
}
