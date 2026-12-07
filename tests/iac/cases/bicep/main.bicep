// Dev case: Key Vault key whose type comes from a param (overridden in main.bicepparam)
@description('Key type; RSA is not allowed in prod')
param keyType string = 'EC'
param deployLegacy bool = false

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: 'kv-dev'
  location: resourceGroup().location
  properties: {
    tenantId: subscription().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
  }

  resource signKey 'keys' = {
    name: 'sign'
    properties: {
      kty: keyType
    }
  }
}

resource legacyKey 'Microsoft.KeyVault/vaults/keys@2023-07-01' = if (deployLegacy) {
  parent: vault
  name: 'legacy'
  properties: {
    kty: 'RSA'
  }
}

resource ecKey 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {
  parent: vault
  name: 'ec'
  properties: {
    kty: 'EC-HSM'
    curveName: 'P-384'
  }
}

resource fdDomain 'Microsoft.Cdn/profiles/customDomains@2026-10-01' = {
  name: 'fd/www'
  properties: {
    hostName: 'www.example.com'
    tlsSettings: {
      certificateType: 'ManagedCertificate'
      serverTlsGroupPolicy: 'Custom'
      serverTlsGroups: [
        'X25519MLKEM768'
        'SecP256r1MLKEM768'
      ]
    }
  }
}

resource fdDefault 'Microsoft.Cdn/profiles/customDomains@2026-10-01' = {
  name: 'fd/api'
  properties: {
    hostName: 'api.example.com'
  }
}
