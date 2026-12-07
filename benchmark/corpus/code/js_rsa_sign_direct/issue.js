'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');

function createIssuerKey() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  fs.writeFileSync('issuer_pub.pem', publicKey.export({ type: 'spki', format: 'pem' }));
  return privateKey;
}

function issueLicense(privateKey, customer, seats) {
  const body = Buffer.from(JSON.stringify({ customer, seats, issued: Date.now() }));
  const signature = crypto.sign('sha256', body, privateKey);
  return `${body.toString('base64url')}.${signature.toString('base64url')}`;
}

if (require.main === module) {
  const key = createIssuerKey();
  console.log(issueLicense(key, process.argv[2], Number(process.argv[3] || 5)));
}

module.exports = { createIssuerKey, issueLicense };
