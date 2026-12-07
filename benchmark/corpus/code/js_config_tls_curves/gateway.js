'use strict';
const fs = require('node:fs');
const tls = require('node:tls');
const cfg = require('./config/tls.json');

const server = tls.createServer({
  cert: fs.readFileSync(cfg.certFile),
  key: fs.readFileSync(cfg.keyFile),
  ecdhCurve: process.env.TLS_CURVES || cfg.ecdhCurve,
  minVersion: cfg.minVersion,
});

server.on('secureConnection', (sock) => sock.pipe(sock));
server.listen(cfg.port);
