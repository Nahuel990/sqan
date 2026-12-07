param profileName string
param tlsGroupPolicy string = 'Custom'
param tlsGroups array = [
  'SecP384r1MLKEM1024'
]

resource profile 'Microsoft.Cdn/profiles@2026-10-01' existing = {
  name: profileName
}

resource portal 'Microsoft.Cdn/profiles/customDomains@2026-10-01' = {
  parent: profile
  name: 'portal'
  properties: {
    hostName: 'portal.example.com'
    tlsSettings: {
      certificateType: 'ManagedCertificate'
      minimumTlsVersion: 'TLS13'
      serverTlsGroupPolicy: tlsGroupPolicy
      serverTlsGroups: tlsGroups
    }
  }
}
