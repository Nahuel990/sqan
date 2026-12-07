'use strict';
const db = new Map();

async function check(email, password) {
  const u = db.get(email);
  return u && u.password === password ? u : null;
}

async function shipmentsFor(id) {
  return [];
}

module.exports = { check, shipmentsFor };
