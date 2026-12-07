'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const DIR = process.env.KEYSTORE_DIR || path.join(__dirname, '..', 'state');

function loadOrCreateIdentity() {
  const file = path.join(DIR, 'identity.pem');
  if (fs.existsSync(file)) return crypto.createPrivateKey(fs.readFileSync(file));
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  fs.mkdirSync(DIR, { recursive: true });
  fs.writeFileSync(file, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  return privateKey;
}

function signChallenge(identity, challenge) {
  return crypto.sign('sha256', challenge, { key: identity, dsaEncoding: 'ieee-p1363' });
}

module.exports = { loadOrCreateIdentity, signChallenge };
