# Dev case: direct values and documented defaults.
# Note: we plan to rotate the old RSA_2048 key; this comment must not be reported.

resource "aws_kms_key" "signing" {
  description              = "signing key"
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "data" {
  description = "symmetric data key"
}

resource "aws_kms_key" "pqsign" {
  customer_master_key_spec = "ML_DSA_65"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "disabled" {
  count                    = 0
  customer_master_key_spec = "RSA_4096"
}

resource "aws_lb_listener" "web" {
  load_balancer_arn = aws_lb.web.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
  certificate_arn   = aws_acm_certificate.web.arn
}

resource "aws_lb_listener" "tcp_tls" {
  load_balancer_arn = aws_lb.nlb.arn
  port              = 8443
  protocol          = "TLS"
  certificate_arn   = aws_acm_certificate.web.arn
}

resource "aws_lb_listener" "plain" {
  load_balancer_arn = aws_lb.web.arn
  port              = 80
  protocol          = "HTTP"
}

resource "aws_cloudfront_distribution" "cdn" {
  enabled = true
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

resource "aws_api_gateway_domain_name" "api" {
  domain_name     = "api.example.com"
  security_policy = "SecurityPolicy_TLS13_1_2_PQ_2025_09"
}

resource "aws_api_gateway_domain_name" "legacy" {
  domain_name = "legacy.example.com"
}

resource "tls_private_key" "ca" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P384"
}

resource "tls_self_signed_cert" "ca" {
  private_key_pem = tls_private_key.ca.private_key_pem
  validity_period_hours = 8760
}

resource "google_compute_ssl_policy" "old" {
  name                      = "old"
  post_quantum_key_exchange = "DEFERRED"
}

resource "google_compute_ssl_policy" "plain" {
  name = "plain"
}

resource "google_kms_crypto_key" "sign" {
  name     = "sign"
  key_ring = "ring"
  purpose  = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "EC_SIGN_P256_SHA256"
  }
}

resource "azurerm_key_vault_key" "k" {
  name         = "k"
  key_vault_id = "id"
  key_type     = "RSA-HSM"
  key_size     = 3072
  key_opts     = ["sign", "verify"]
}

resource "azurerm_cdn_frontdoor_custom_domain" "d" {
  name                     = "d"
  cdn_frontdoor_profile_id = "p"
  host_name                = "www.example.com"
  tls {
    certificate_type = "ManagedCertificate"
  }
}

resource "aws_transfer_server" "sftp" {
  security_policy_name = "TransferSecurityPolicy-2025-03"
}

resource "aws_key_pair" "deployer" {
  key_name   = "deployer"
  public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGv5eXmVb3NHbQrqkM0kJkR1vY0e1n2x3c4v5b6n7m8 dev@example"
}
