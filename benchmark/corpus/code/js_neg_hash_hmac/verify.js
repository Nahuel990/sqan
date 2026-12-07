'use strict';
const crypto = require('node:crypto');

function verifyWebhook(secret, rawBody, headerSig) {
  const expected = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  const a = Buffer.from(expected);
  const b = Buffer.from(String(headerSig));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function bodyId(rawBody) {
  return crypto.createHash('sha512').update(rawBody).digest('base64url');
}

module.exports = { verifyWebhook, bodyId };
