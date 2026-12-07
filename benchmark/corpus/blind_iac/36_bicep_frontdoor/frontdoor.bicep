param profileName string
param secretId string

resource profile 'Microsoft.Cdn/profiles@2026-10-01' existing = {
  name: profileName
}

resource wwwDomain 'Microsoft.Cdn/profiles/customDomains@2026-10-01' = {
  parent: profile
  name: 'www'
  properties: {
    hostName: 'www.example.com'
    tlsSettings: {
      certificateType: 'ManagedCertificate'
      minimumTlsVersion: 'TLS12'
    }
  }
}

resource apiDomain 'Microsoft.Cdn/profiles/customDomains@2026-10-01' = {
  parent: profile
  name: 'api'
  properties: {
    hostName: 'api.example.com'
    tlsSettings: {
      certificateType: 'CustomerCertificate'
      minimumTlsVersion: 'TLS13'
      secret: {
        id: secretId
      }
      serverTlsGroupPolicy: 'Custom'
      serverTlsGroups: [
        'X25519MLKEM768'
        'SecP256r1MLKEM768'
      ]
    }
  }
}

resource legacyDomain 'Microsoft.Cdn/profiles/customDomains@2026-10-01' = {
  parent: profile
  name: 'legacy'
  properties: {
    hostName: 'legacy.example.com'
    tlsSettings: {
      certificateType: 'ManagedCertificate'
      minimumTlsVersion: 'TLS12'
      serverTlsGroupPolicy: 'Custom'
      serverTlsGroups: [
        'X25519'
        'prime256v1'
      ]
    }
  }
}
