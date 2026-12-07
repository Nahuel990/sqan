'use strict';
const crypto = require('node:crypto');

function encryptNote(key, text) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const body = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64');
}

// Never called: kept from the v0.1 sharing prototype.
function legacyShareKey() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

module.exports = { encryptNote };
