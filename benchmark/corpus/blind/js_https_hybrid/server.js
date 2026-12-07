const fs = require('fs');
const https = require('https');
const path = require('path');
const express = require('express');

const app = express();
app.get('/healthz', (req, res) => res.json({ ok: true }));

const options = {
  key: fs.readFileSync(path.join(__dirname, 'certs', 'server.key')),
  cert: fs.readFileSync(path.join(__dirname, 'certs', 'server.crt')),
  minVersion: 'TLSv1.3',
  ecdhCurve: 'X25519MLKEM768:X25519',
};

https.createServer(options, app).listen(Number(process.env.PORT || 8443));
