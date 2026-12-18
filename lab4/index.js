// Lab 4: token_auth where users are checked and tokens are issued by Auth0 (password grant).
// Extra: user registration through the Management API and refresh of a token that is about to expire.
const express = require('express');
const path = require('path');
const a = require('../common/auth0');

const port = Number(process.env.PORT || 3000);
// Refresh when fewer than this many seconds of token life are left.
const REFRESH_BEFORE = Number(process.env.REFRESH_BEFORE || 240);
const t = a.tenant();

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Refresh tokens stay on the server, keyed by the user id (sub); the browser holds only the access token.
const refreshTokens = new Map(Object.entries(a.load('lab4_refresh.json') || {}));
const persist = () => a.save('lab4_refresh.json', Object.fromEntries(refreshTokens));

const log = (...args) => console.log(new Date().toISOString().slice(11, 19), ...args);

const exp = (token) => Number(String(a.claims(token).exp).split(' ')[0]);

async function userinfo(token) {
    const res = await fetch(`https://${t.domain}/userinfo`, { headers: { authorization: `Bearer ${token}` } });
    return res.ok ? res.json() : null;
}

async function issue(res, body, how) {
    const claims = a.claims(body.access_token);
    if (body.refresh_token) {
        refreshTokens.set(claims.sub, body.refresh_token);
        persist();
    }
    log(`${how}: token for ${claims.sub}, expires in ${body.expires_in}s`);
    res.json({ token: body.access_token, expires_in: body.expires_in, expires_at: exp(body.access_token) });
}

// Check of the bearer token: Auth0 /userinfo accepts only a valid, unexpired token.
app.use(async (req, res, next) => {
    const header = req.get('Authorization') || '';
    if (!header.startsWith('Bearer ')) return next();
    const token = header.slice(7);
    let claims;
    try {
        claims = a.claims(token);
    } catch {
        return res.status(401).json({ error: 'malformed_token' });
    }
    const left = exp(token) - Math.floor(Date.now() / 1000);
    let current = token;
    if (left < REFRESH_BEFORE && refreshTokens.has(claims.sub)) {
        const r = await a.refreshGrant(t, refreshTokens.get(claims.sub));
        if (r.status === 200) {
            current = r.body.access_token;
            if (r.body.refresh_token) refreshTokens.set(claims.sub, r.body.refresh_token);
            res.set('X-Access-Token', current);
            res.set('X-Token-Exp', String(exp(current)));
            log(`token for ${claims.sub} had ${left}s left -> refreshed, new one expires in ${r.body.expires_in}s`);
        } else {
            log(`refresh for ${claims.sub} failed: HTTP ${r.status} ${r.body.error}`);
        }
    }
    const profile = await userinfo(current);
    if (!profile) {
        log(`rejected token for ${claims.sub} (${left}s left)`);
        return res.status(401).json({ error: 'invalid_token' });
    }
    req.user = { ...profile, token: current, expires_at: exp(current) };
    next();
});

app.get('/', (req, res) => {
    if (req.user) {
        return res.json({
            username: req.user.name || req.user.email,
            email: req.user.email,
            sub: req.user.sub,
            token_expires_at: req.user.expires_at,
            refreshed: Boolean(res.get('X-Access-Token')),
            logout: `http://localhost:${port}/logout`,
        });
    }
    res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/logout', (req, res) => res.redirect('/'));

app.post('/api/logout', async (req, res) => {
    if (req.user && refreshTokens.has(req.user.sub)) {
        await fetch(`https://${t.domain}/oauth/revoke`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ client_id: t.clientId, client_secret: t.clientSecret, token: refreshTokens.get(req.user.sub) }),
        });
        refreshTokens.delete(req.user.sub);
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
    const mgmt = await a.mgmtToken(t);
    const r = await a.mgmt(t, mgmt, 'POST', '/users', { email: login, password, name: name || login, connection: t.connection });
    if (r.status !== 201) {
        log(`register ${login} failed: HTTP ${r.status} ${r.body.message}`);
        return res.status(r.status).json({ error: r.body.errorCode || r.body.error, message: r.body.message });
    }
    log(`registered ${login} as ${r.body.user_id}`);
    const login2 = await a.passwordGrant(t, login, password);
    if (login2.status !== 200) return res.status(500).json({ error: login2.body.error });
    return issue(res, login2.body, `login after register ${login}`);
});

app.listen(port, () => {
    log(`lab4 listening on http://localhost:${port}, tenant ${t.domain}, refresh when < ${REFRESH_BEFORE}s left`);
});
