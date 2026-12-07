'use strict';
const fs = require('fs');
const config = require('config');
const jwt = require('jsonwebtoken');

const opts = config.get('jwt');
const privateKey = fs.readFileSync(opts.privateKeyFile);
const publicKey = fs.readFileSync(opts.publicKeyFile);

function issueToken(user) {
  return jwt.sign({ sub: user.id, role: user.role }, privateKey, {
    algorithm: opts.algorithm,
    issuer: opts.issuer,
    expiresIn: opts.expiresIn,
  });
}

function requireAuth(req, res, next) {
  const raw = (req.headers.authorization || '').replace(/^Bearer /, '');
  jwt.verify(raw, publicKey, { algorithms: [opts.algorithm], issuer: opts.issuer }, (err, claims) => {
    if (err) return res.status(401).json({ error: 'invalid token' });
    req.user = claims;
    next();
  });
}

module.exports = { issueToken, requireAuth };
