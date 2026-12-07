resource "azurerm_key_vault_key" "disk_encryption" {
  name         = "des-key"
  key_vault_id = azurerm_key_vault.main.id
  key_type     = "RSA-HSM"
  key_size     = 3072
  key_opts     = ["wrapKey", "unwrapKey"]
}

resource "azurerm_key_vault_key" "jwt" {
  name         = "jwt-signing"
  key_vault_id = azurerm_key_vault.main.id
  key_type     = "EC"
  key_opts     = ["sign", "verify"]
}
