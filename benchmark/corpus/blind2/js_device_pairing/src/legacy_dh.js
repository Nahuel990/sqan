'use strict';
// Used by firmware < 3.0 only. Selected at runtime when the device reports an old version.
const crypto = require('node:crypto');

function legacyExchange(peerKeyB64) {
  const dh = crypto.getDiffieHellman('modp14');
  dh.generateKeys();
  return { pub: dh.getPublicKey('base64'), secret: dh.computeSecret(Buffer.from(peerKeyB64, 'base64')) };
}

module.exports = { legacyExchange };
