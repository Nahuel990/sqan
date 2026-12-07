# signing-service

Terraform for the signing service.

## Example

```hcl
resource "tls_private_key" "example" {
  algorithm = "RSA"
  rsa_bits  = 2048
}
```

The production key lives in KMS (see `main.tf`).
