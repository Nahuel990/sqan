variable "listeners" {
  default = {}
}

variable "default_protocol" {
  default = "HTTP"
}

variable "alb" {
  type = object({
    name       = optional(string)
    ssl_policy = optional(string, "ELBSecurityPolicy-TLS13-1-2-2021-06")
  })
  default = {}
}

variable "vms" {
  default = {}
}

resource "aws_lb_listener" "this" {
  for_each   = { for k, v in var.listeners : k => v }
  protocol   = each.value.protocol
  ssl_policy = contains(["HTTPS", "TLS"], coalesce(each.value.protocol, var.default_protocol)) ? coalesce(each.value.ssl_policy, "ELBSecurityPolicy-TLS13-1-3-2021-06") : each.value.ssl_policy
}

module "kms" {
  source  = "terraform-aws-modules/kms/aws"
  version = "4.0.0"

  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P256"
  description              = "RSA_SIGN_PKCS1_2048_SHA256 in a description is not a value"
}

module "lb" {
  source = "terraform-aws-modules/alb/aws"
  listeners = {
    https = {
      port       = 443
      ssl_policy = var.alb.ssl_policy
    }
  }
}

module "vm" {
  source   = "./modules/vm"
  for_each = var.vms
}

resource "kubernetes_manifest" "cert" {
  manifest = {
    apiVersion = "cert-manager.io/v1"
    kind       = "Certificate"
    metadata   = { name = "web" }
    spec = {
      privateKey = {
        algorithm = "ECDSA"
      }
    }
  }
}

resource "kubectl_manifest" "cert2" {
  yaml_body = <<YAML
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: api
spec:
  privateKey:
    algorithm: RSA
YAML
}
