const crypto = require('crypto');

const CURVE = 'prime256v1';

function startPairing() {
  const ecdh = crypto.createECDH(CURVE);
  const pub = ecdh.generateKeys('base64', 'compressed');
  return { ecdh, pub };
}

function finishPairing(ecdh, peerPub) {
  const secret = ecdh.computeSecret(peerPub, 'base64');
  return Buffer.from(crypto.hkdfSync('sha256', secret, Buffer.alloc(0), Buffer.from('pairing v1'), 32));
}

function deviceIdentity() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { publicKey, privateKey };
}

function signChallenge(privateKey, challenge) {
  return crypto.sign(null, Buffer.from(challenge), privateKey);
}

module.exports = { startPairing, finishPairing, deviceIdentity, signChallenge };
