'use strict';
const http = require('node:http');
const { mintAccessToken } = require('./lib/tokens');

http
  .createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/token') {
      const token = mintAccessToken('demo-user', ['orders:read']);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ access_token: token }));
      return;
    }
    res.writeHead(404).end();
  })
  .listen(8080);
