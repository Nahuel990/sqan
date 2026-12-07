'use strict';
const https = require('node:https');
const fs = require('node:fs');

https
  .createServer({ cert: fs.readFileSync('certs/server.crt'), key: fs.readFileSync(process.env.DEV_TLS_KEY) }, (req, res) => {
    res.end('ok');
  })
  .listen(3443);
