terraform {
  required_version = ">= 1.9.0"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "5.74.0" }
    google  = { source = "hashicorp/google", version = "6.9.0" }
    azurerm = { source = "hashicorp/azurerm", version = "4.8.0" }
    tls     = { source = "hashicorp/tls", version = "4.0.6" }
  }
}
