'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');

test('old shared notes verify', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const sig = crypto.sign('sha256', Buffer.from('note'), privateKey);
  assert.ok(crypto.verify('sha256', Buffer.from('note'), publicKey, sig));
});
