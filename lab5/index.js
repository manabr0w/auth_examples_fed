// Lab 5: lab 4 where the server checks the JWT signature itself (RS256, key from /pem)
// instead of asking Auth0, and the browser gets the token encrypted (JWE).
const express = require('express');
const path = require('path');
const a = require('../common/auth0');
const jwt = require('./jwt');

const port = Number(process.env.PORT || 3000);
const REFRESH_BEFORE = Number(process.env.REFRESH_BEFORE || 240);
// ENCRYPT=0 gives the browser the plain signed JWT.
const ENCRYPT = process.env.ENCRYPT !== '0';
const t = a.tenant();

const app = express();
app.use(express.json());

// Server-side data per user (sub): refresh token and profile from the id_token.
const store = new Map(Object.entries(a.load('lab5_store.json') || {}));
const persist = () => a.save('lab5_store.json', Object.fromEntries(store));
const log = (...args) => console.log(new Date().toISOString().slice(11, 19), ...args);

const forClient = (token) => (ENCRYPT ? jwt.seal(token) : token);

async function issue(res, body, how) {
    const { payload } = await jwt.verify(t, body.access_token);
    const id = body.id_token ? a.claims(body.id_token) : {};
    store.set(payload.sub, { refresh_token: body.refresh_token, name: id.name, email: id.email });
    persist();
    log(`${how}: signature OK (kid ${a.claims(body.access_token).kid}), sub ${payload.sub}, expires in ${body.expires_in}s`);
    res.json({ token: await forClient(body.access_token), expires_in: body.expires_in, expires_at: payload.exp, encrypted: ENCRYPT });
}

app.use(async (req, res, next) => {
    const header = req.get('Authorization') || '';
    if (!header.startsWith('Bearer ')) return next();
    let token = header.slice(7);
    let payload;
    try {
        if (jwt.isJwe(token)) token = await jwt.unseal(token);
        ({ payload } = await jwt.verify(t, token));
    } catch (e) {
        log(`rejected token: ${e.code || e.name}: ${e.message}`);
        return res.status(401).json({ error: 'invalid_token', reason: e.code || e.message });
    }
    const left = payload.exp - Math.floor(Date.now() / 1000);
    const user = store.get(payload.sub) || {};
    if (left < REFRESH_BEFORE && user.refresh_token) {
        const r = await a.refreshGrant(t, user.refresh_token);
        if (r.status === 200) {
            ({ payload } = await jwt.verify(t, r.body.access_token));
            if (r.body.refresh_token) user.refresh_token = r.body.refresh_token;
            res.set('X-Access-Token', await forClient(r.body.access_token));
            res.set('X-Token-Exp', String(payload.exp));
            log(`token of ${payload.sub} had ${left}s left -> refreshed, new signature OK, expires in ${r.body.expires_in}s`);
        } else {
            log(`refresh for ${payload.sub} failed: HTTP ${r.status} ${r.body.error}`);
        }
    }
    req.user = { ...user, sub: payload.sub, expires_at: payload.exp };
    next();
});

app.get('/', (req, res) => {
    if (req.user) {
        return res.json({
            username: req.user.name || req.user.email || req.user.sub,
            sub: req.user.sub,
            token_expires_at: req.user.expires_at,
            refreshed: Boolean(res.get('X-Access-Token')),
            logout: `http://localhost:${port}/logout`,
        });
    }
    res.sendFile(path.join(__dirname, '..', 'lab4', 'index.html'));
});

app.get('/logout', (req, res) => res.redirect('/'));

app.post('/api/logout', async (req, res) => {
    const user = req.user && store.get(req.user.sub);
    if (user?.refresh_token) {
        await fetch(`https://${t.domain}/oauth/revoke`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ client_id: t.clientId, client_secret: t.clientSecret, token: user.refresh_token }),
        });
        store.delete(req.user.sub);
        persist();
        log(`refresh token of ${req.user.sub} revoked`);
    }
    res.status(204).send();
});

app.post('/api/login', async (req, res) => {
    const { login, password } = req.body;
    const r = await a.passwordGrant(t, login, password);
    if (r.status !== 200) {
        log(`login ${login} failed: HTTP ${r.status} ${r.body.error}`);
        return res.status(401).json({ error: r.body.error, message: r.body.error_description });
    }
    return issue(res, r.body, `login ${login}`);
});

app.post('/api/register', async (req, res) => {
    const { login, password, name } = req.body;
    const r = await a.mgmt(t, await a.mgmtToken(t), 'POST', '/users', { email: login, password, name: name || login, connection: t.connection });
    if (r.status !== 201) {
        log(`register ${login} failed: HTTP ${r.status} ${r.body.message}`);
        return res.status(r.status).json({ error: r.body.errorCode || r.body.error, message: r.body.message });
    }
    log(`registered ${login} as ${r.body.user_id}`);
    const l = await a.passwordGrant(t, login, password);
    if (l.status !== 200) return res.status(500).json({ error: l.body.error });
    return issue(res, l.body, `login after register ${login}`);
});

jwt.loadKey(t).then(() => {
    app.listen(port, () => log(`lab5 listening on http://localhost:${port}, key from https://${t.domain}/pem, JWE ${ENCRYPT ? 'on' : 'off'}`));
});
