'use strict';
const express = require('express');
const config = require('config');
const { issueToken, requireAuth } = require('./lib/auth');
const users = require('./lib/users');

const app = express();
app.use(express.json());

app.post('/login', async (req, res) => {
  const user = await users.check(req.body.email, req.body.password);
  if (!user) return res.sendStatus(401);
  res.json({ token: issueToken(user) });
});

app.get('/shipments', requireAuth, async (req, res) => {
  res.json(await users.shipmentsFor(req.user.sub));
});

app.listen(config.get('server.port'));
