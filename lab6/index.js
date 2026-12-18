// Lab 6: lab 5 with the login page replaced by the provider's own (Auth0 Universal Login).
// GET /login redirects to /authorize; the redirect back with ?code= is exchanged for tokens (authorization_code grant).
const crypto = require('crypto');
const express = require('express');
const cookieParser = require('cookie-parser');
const path = require('path');
const a = require('../common/auth0');
const jwt = require('../lab5/jwt');

const port = Number(process.env.PORT || 3000);
const REDIRECT_URI = process.env.REDIRECT_URI || `http://localhost:${port}`;
const REFRESH_BEFORE = Number(process.env.REFRESH_BEFORE || 240);
const t = a.tenant();

const app = express();
app.use(express.json());
app.use(cookieParser());

const store = new Map(Object.entries(a.load('lab6_store.json') || {}));
const persist = () => a.save('lab6_store.json', Object.fromEntries(store));
const log = (...args) => console.log(new Date().toISOString().slice(11, 19), ...args);

app.get('/login', (req, res) => {
    // state ties the redirect back to this browser (CSRF protection).
    const state = crypto.randomBytes(16).toString('base64url');
    res.cookie('oauth_state', state, { httpOnly: true, sameSite: 'lax', maxAge: 10 * 60 * 1000 });
    const url = new URL(`https://${t.domain}/authorize`);
    url.search = new URLSearchParams({
        client_id: t.clientId,
        redirect_uri: REDIRECT_URI,
        response_type: 'code',
        response_mode: 'query',
        scope: 'openid profile email offline_access',
        audience: t.audience,
        state,
    });
    log(`redirect to ${url.origin}${url.pathname}?client_id=${t.clientId}&redirect_uri=${REDIRECT_URI}&response_type=code&response_mode=query`);
    res.redirect(url.toString());
});

// The redirect back lands on REDIRECT_URI (/) with ?code=...&state=...
async function callback(req, res) {
    const { code, state, error, error_description: description } = req.query;
    if (error) {
        log(`authorize error: ${error} ${description}`);
        return res.status(400).send(`Login failed: ${error}: ${description}`);
    }
    if (!state || state !== req.cookies.oauth_state) {
        log('state mismatch: the redirect was not started by this browser');
        return res.status(400).send('Invalid state');
    }
    res.clearCookie('oauth_state');
    const r = await a.tokenRequest(t, { grant_type: 'authorization_code', code, redirect_uri: REDIRECT_URI });
    if (r.status !== 200) {
        log(`code exchange failed: HTTP ${r.status} ${r.body.error} ${r.body.error_description}`);
        return res.status(401).send(`Code exchange failed: ${r.body.error}`);
    }
    const { payload } = await jwt.verify(t, r.body.access_token);
    const id = a.claims(r.body.id_token);
    store.set(payload.sub, { refresh_token: r.body.refresh_token, name: id.name, email: id.email });
    persist();
    log(`code ${code.slice(0, 6)}… exchanged: signature OK, sub ${payload.sub} (${id.email}), refresh_token ${r.body.refresh_token ? 'received' : 'missing'}, expires in ${r.body.expires_in}s`);
    const sealed = await jwt.seal(r.body.access_token);
    // The token goes to sessionStorage, and the code disappears from the address bar.
    res.send(`<!doctype html><script>
        sessionStorage.setItem('token', ${JSON.stringify(sealed)});
        sessionStorage.setItem('exp', ${JSON.stringify(String(payload.exp))});
        sessionStorage.setItem('event', 'logged in through Auth0 (authorization code), token expires in ${r.body.expires_in}s');
        location.replace('/');
    </script>`);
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
        log(`rejected token: ${e.code || e.name}`);
        return res.status(401).json({ error: 'invalid_token', reason: e.code || e.message });
    }
    const left = payload.exp - Math.floor(Date.now() / 1000);
    const user = store.get(payload.sub) || {};
    if (left < REFRESH_BEFORE && user.refresh_token) {
        const r = await a.refreshGrant(t, user.refresh_token);
        if (r.status === 200) {
            ({ payload } = await jwt.verify(t, r.body.access_token));
            if (r.body.refresh_token) user.refresh_token = r.body.refresh_token;
            res.set('X-Access-Token', await jwt.seal(r.body.access_token));
            res.set('X-Token-Exp', String(payload.exp));
            log(`token of ${payload.sub} had ${left}s left -> refreshed, expires in ${r.body.expires_in}s`);
        }
    }
    req.user = { ...user, sub: payload.sub, expires_at: payload.exp };
    next();
});

app.get('/', async (req, res) => {
    if (req.query.code || req.query.error) return callback(req, res);
    if (req.user) {
        return res.json({ username: req.user.name || req.user.email, sub: req.user.sub, token_expires_at: req.user.expires_at, refreshed: Boolean(res.get('X-Access-Token')) });
    }
    res.sendFile(path.join(__dirname, 'index.html'));
});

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
    res.json({ logout: `https://${t.domain}/v2/logout?client_id=${t.clientId}&returnTo=${encodeURIComponent(REDIRECT_URI)}` });
});

jwt.loadKey(t).then(() => {
    app.listen(port, () => log(`lab6 listening on ${REDIRECT_URI}, tenant ${t.domain}`));
});
