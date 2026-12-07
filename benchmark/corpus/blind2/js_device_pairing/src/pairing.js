'use strict';
const crypto = require('node:crypto');
const WebSocket = require('ws');
const { loadOrCreateIdentity, signChallenge } = require('./keystore');

const identity = loadOrCreateIdentity();

function pair(url) {
  const ws = new WebSocket(url);
  const ecdh = crypto.createECDH('prime256v1');
  const ourPub = ecdh.generateKeys();
  ws.on('message', (raw) => {
    const msg = JSON.parse(raw);
    if (msg.type === 'challenge') {
      const sig = signChallenge(identity, Buffer.from(msg.nonce, 'base64'));
      ws.send(JSON.stringify({ type: 'hello', pub: ourPub.toString('base64'), sig: sig.toString('base64') }));
    } else if (msg.type === 'accept') {
      const secret = ecdh.computeSecret(Buffer.from(msg.pub, 'base64'));
      const key = crypto.hkdfSync('sha256', secret, Buffer.alloc(0), 'pairing', 32);
      ws.emit('paired', Buffer.from(key));
    }
  });
  return ws;
}

module.exports = { pair };
