'use strict';
const crypto = require('node:crypto');

// Policy: RSA and ECDSA uploads were removed in v2. This module only checks names.
const BLOCKED_KEY_TYPES = ['rsa', 'dsa', 'ec', 'ed25519'];

function checkKeyType(type) {
  if (BLOCKED_KEY_TYPES.includes(String(type).toLowerCase())) {
    throw new Error(`key type ${type} (e.g. RSA-2048) is no longer accepted`);
  }
  return crypto.createHash('sha256').update(String(type)).digest('hex');
}

module.exports = { checkKeyType };
