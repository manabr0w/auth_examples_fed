// Prints the logins recorded by lab2/login.js as a table.
const fs = require('fs');
const path = require('path');

const file = path.join(__dirname, '..', 'results', 'lab2', 'logins.jsonl');
const rows = fs.readFileSync(file, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
console.table(rows.map((r, i) => ({ '#': i + 1, time: r.time.replace('T', ' ').slice(0, 19), roles: r.roles, logins_count: r.logins_count, token_iat: r.token_iat.split(' (')[0] })));
