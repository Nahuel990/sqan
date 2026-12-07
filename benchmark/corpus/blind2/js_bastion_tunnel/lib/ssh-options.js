'use strict';
// Kept in one place so security review only has to read this file.
module.exports = {
  kex: ['mlkem768x25519-sha256', 'curve25519-sha256'],
  serverHostKey: ['ssh-ed25519', 'rsa-sha2-512'],
  cipher: ['chacha20-poly1305@openssh.com', 'aes256-gcm@openssh.com'],
  hmac: ['hmac-sha2-256-etm@openssh.com'],
};
