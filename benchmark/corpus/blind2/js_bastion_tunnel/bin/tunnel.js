#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const net = require('node:net');
const { Client } = require('ssh2');
const yargs = require('yargs');
const algorithms = require('../lib/ssh-options');

const argv = yargs(process.argv.slice(2))
  .option('host', { demandOption: true })
  .option('key', { default: `${process.env.HOME}/.ssh/bastion_tunnel_key` })
  .option('local', { default: 15432 })
  .option('remote', { default: 'db.internal:5432' }).argv;

const conn = new Client();
conn.on('ready', () => {
  const [rhost, rport] = argv.remote.split(':');
  net.createServer((sock) => {
    conn.forwardOut('127.0.0.1', argv.local, rhost, Number(rport), (err, stream) => {
      if (err) return sock.destroy();
      sock.pipe(stream).pipe(sock);
    });
  }).listen(argv.local);
});
conn.connect({ host: argv.host, username: 'tunnel', privateKey: fs.readFileSync(argv.key), algorithms });
