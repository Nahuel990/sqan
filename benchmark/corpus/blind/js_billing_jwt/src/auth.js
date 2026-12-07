const fs = require('fs');
const jwt = require('jsonwebtoken');
const config = require('config');

const jwtCfg = config.get('jwt');
const privateKey = fs.readFileSync(jwtCfg.privateKeyPath);
const publicKey = fs.readFileSync(jwtCfg.publicKeyPath);

function issueToken(user) {
  return jwt.sign({ sub: user.id, role: user.role }, privateKey, {
    algorithm: jwtCfg.algorithm,
    issuer: jwtCfg.issuer,
    expiresIn: jwtCfg.expiresIn,
  });
}

function requireAuth(req, res, next) {
  const header = req.get('authorization') || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).end();
  try {
    req.user = jwt.verify(token, publicKey, { algorithms: [jwtCfg.algorithm], issuer: jwtCfg.issuer });
    return next();
  } catch (err) {
    return res.status(401).json({ error: 'invalid token' });
  }
}

module.exports = { issueToken, requireAuth };
