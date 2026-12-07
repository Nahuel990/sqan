resource "aws_api_gateway_domain_name" "public_api" {
  domain_name              = "api.example.com"
  regional_certificate_arn = var.regional_cert_arn
  security_policy          = "TLS_1_2"

  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

resource "aws_api_gateway_domain_name" "partner_api" {
  domain_name              = "partners.example.com"
  regional_certificate_arn = var.regional_cert_arn
  security_policy          = "SecurityPolicy_TLS13_1_2_PQ_2025_09"
  endpoint_access_mode     = "STRICT"

  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

variable "regional_cert_arn" {
  type = string
}
