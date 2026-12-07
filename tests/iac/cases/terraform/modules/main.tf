module "signing_keys" {
  source = "./modules/kms"
  spec   = "ECC_NIST_P384"
}

module "disabled_keys" {
  source = "./modules/kms"
  count  = 0
  spec   = "RSA_2048"
}

module "default_keys" {
  source = "./modules/kms"
}

module "registry" {
  source  = "terraform-aws-modules/kms/aws"
  version = "3.0.0"
  customer_master_key_spec = "RSA_4096"
}
