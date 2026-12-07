resource "aws_kms_key" "token_signer" {
  description              = "JWT signing key (${var.env})"
  customer_master_key_spec = var.token_key_spec
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_alias" "token_signer" {
  name          = "alias/${var.env}-token-signer"
  target_key_id = aws_kms_key.token_signer.key_id
}
