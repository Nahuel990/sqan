const crypto = require('crypto');

// We used to sign manifests with RSA here; see ADR-12 for why that moved to the release pipeline.
function digest(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function encrypt(key, plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), ct]);
}

function etag(key, name) {
  return crypto.createHmac('sha256', key).update(name).digest('base64url');
}

module.exports = { digest, encrypt, etag };
