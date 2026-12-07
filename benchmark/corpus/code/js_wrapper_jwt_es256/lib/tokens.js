'use strict';
const jwt = require('jsonwebtoken');
const fs = require('node:fs');

const signingKey = fs.readFileSync(process.env.JWT_KEY_FILE, 'utf8');

function mintAccessToken(userId, scopes) {
  return jwt.sign({ sub: userId, scope: scopes.join(' ') }, signingKey, { algorithm: 'ES256', expiresIn: '15m' });
}

module.exports = { mintAccessToken };
