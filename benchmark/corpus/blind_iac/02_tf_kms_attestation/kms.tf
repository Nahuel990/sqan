resource "aws_kms_key" "attestation" {
  description              = "Firmware attestation signatures"
  customer_master_key_spec = "ML_DSA_65"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "webhook_mac" {
  description              = "Webhook payload MAC"
  customer_master_key_spec = "HMAC_256"
  key_usage                = "GENERATE_VERIFY_MAC"
}

output "attestation_key_arn" {
  value = aws_kms_key.attestation.arn
}
