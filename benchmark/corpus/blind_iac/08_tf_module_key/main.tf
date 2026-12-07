module "edge_identity" {
  source    = "./modules/node-key"
  name      = "edge"
  algorithm = "ED25519"
}

module "core_identity" {
  source = "./modules/node-key"
  name   = "core"
}
