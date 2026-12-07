resource "aws_acm_certificate" "shop" {
  domain_name       = "shop.example.com"
  validation_method = "DNS"
  key_algorithm     = "EC_prime256v1"

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_acm_certificate" "docs" {
  domain_name               = "docs.example.com"
  subject_alternative_names = ["www.docs.example.com"]
  validation_method         = "DNS"
}
