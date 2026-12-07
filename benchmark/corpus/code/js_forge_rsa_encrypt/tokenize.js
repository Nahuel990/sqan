'use strict';
const forge = require('node-forge');
const fs = require('node:fs');

const processorKey = forge.pki.publicKeyFromPem(fs.readFileSync(process.env.PROCESSOR_KEY_PEM, 'utf8'));

function encryptPan(pan) {
  const encrypted = processorKey.encrypt(pan, 'RSA-OAEP', { md: forge.md.sha256.create() });
  return forge.util.encode64(encrypted);
}

module.exports = { encryptPan };
