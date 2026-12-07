'use strict';
const crypto = require('node:crypto');

class Handshake {
  constructor() {
    this.ecdh = crypto.createECDH('prime256v1');
    this.publicKey = this.ecdh.generateKeys();
  }

  deriveKey(peerPublicKey) {
    const shared = this.ecdh.computeSecret(peerPublicKey);
    return Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.alloc(0), 'p2p v1', 32));
  }
}

module.exports = { Handshake };
