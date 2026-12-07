param vaultName string
param cmkKeyType string = 'RSA'

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: vaultName
}

resource cmk 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {
  parent: vault
  name: 'storage-cmk'
  properties: {
    kty: cmkKeyType
    keySize: 3072
    keyOps: [
      'wrapKey'
      'unwrapKey'
    ]
  }
}

resource signing 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {
  parent: vault
  name: 'doc-signing'
  properties: {
    kty: 'EC-HSM'
    curveName: 'P-384'
    keyOps: [
      'sign'
      'verify'
    ]
  }
}
