'use strict';
const { SignJWT, jwtVerify } = require('jose');
const crypto = require('node:crypto');

// Tokens from upstream IdPs are never accepted here; asymmetric algs are refused.
const FORBIDDEN_ALGS = ['RS256', 'ES256', 'EdDSA', 'none'];
const SECRET = crypto.createHash('sha256').update(process.env.SESSION_SECRET || '').digest();

async function mint(sid) {
  return new SignJWT({ sid }).setProtectedHeader({ alg: 'HS256' }).setExpirationTime('2h').sign(SECRET);
}

async function check(token) {
  const header = JSON.parse(Buffer.from(token.split('.')[0], 'base64url'));
  if (FORBIDDEN_ALGS.includes(header.alg)) throw new Error(`alg ${header.alg} not allowed`);
  const { payload } = await jwtVerify(token, SECRET, { algorithms: ['HS256'] });
  return payload;
}

// TODO: drop the RSA mention in the partner docs once all partners use the gateway
module.exports = { mint, check };
