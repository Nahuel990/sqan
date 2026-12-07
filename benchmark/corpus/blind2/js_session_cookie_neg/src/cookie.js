'use strict';
const crypto = require('node:crypto');

const KEY = crypto.scryptSync(process.env.COOKIE_PASSWORD || 'dev', 'cookie-salt', 32);

function seal(value) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const body = Buffer.concat([c.update(JSON.stringify(value)), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), body]).toString('base64url');
}

module.exports = { seal };
