// Small Auth0 client shared by labs 2-6: token endpoint, Management API, output helpers.
const fs = require('fs');
const path = require('path');
const { decodeJwt, decodeProtectedHeader } = require('jose');
const { need } = require('./env');

// TENANT=kpi uses the tenant from the assignment, TENANT=own the student's tenant.
function tenant(name = process.env.TENANT || 'own') {
    const p = name === 'kpi' ? 'KPI_' : 'AUTH0_';
    const domain = need(`${p}DOMAIN`);
    return {
        name,
        domain,
        clientId: need(`${p}CLIENT_ID`),
        clientSecret: need(`${p}CLIENT_SECRET`),
        audience: process.env[`${p}AUDIENCE`] || `https://${domain}/api/v2/`,
        mgmtAudience: `https://${domain}/api/v2/`,
        connection: process.env.AUTH0_CONNECTION || 'Username-Password-Authentication',
    };
}

async function tokenRequest(t, params) {
    const res = await fetch(`https://${t.domain}/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ client_id: t.clientId, client_secret: t.clientSecret, ...params }),
    });
    const body = await res.json().catch(() => ({}));
    return { status: res.status, body };
}

const clientCredentials = (t) => tokenRequest(t, { grant_type: 'client_credentials', audience: t.mgmtAudience });

// password-realm names the connection, so it also works on tenants without a default directory (kpi)
const passwordGrant = (t, username, password, extra = {}) => tokenRequest(t, {
    grant_type: 'http://auth0.com/oauth/grant-type/password-realm',
    realm: t.connection,
    username,
    password,
    audience: t.audience,
    scope: 'openid profile email offline_access',
    ...extra,
});

const refreshGrant = (t, refreshToken) => tokenRequest(t, { grant_type: 'refresh_token', refresh_token: refreshToken });

async function mgmt(t, token, method, apiPath, body) {
    const res = await fetch(`https://${t.domain}/api/v2${apiPath}`, {
        method,
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch { data = text; }
    return { status: res.status, body: data };
}

// Tokens are kept in .tokens/ (ignored by git, mode 600).
const TOKENS = path.join(__dirname, '..', '.tokens');

function save(name, data) {
    fs.mkdirSync(TOKENS, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(TOKENS, name), JSON.stringify(data, null, 2), { mode: 0o600 });
}

function load(name) {
    try { return JSON.parse(fs.readFileSync(path.join(TOKENS, name), 'utf8')); } catch { return null; }
}

// Management API token from client_credentials, reused until a minute before expiry.
async function mgmtToken(t) {
    const cached = load(`mgmt_${t.name}.json`);
    if (cached && cached.expires_at - 60 > Date.now() / 1000) return cached.access_token;
    const { status, body } = await clientCredentials(t);
    if (status !== 200) throw new Error(`client_credentials failed: ${status} ${JSON.stringify(body)}`);
    save(`mgmt_${t.name}.json`, { ...body, expires_at: Math.floor(Date.now() / 1000) + body.expires_in });
    return body.access_token;
}

// Shortened token: enough to compare two tokens, not enough to reuse one.
function short(token) {
    if (!token) return String(token);
    return token.length > 40 ? `${token.slice(0, 24)}…${token.slice(-12)} (${token.length} chars)` : token;
}

const time = (sec) => new Date(sec * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC');

function claims(token) {
    const header = decodeProtectedHeader(token);
    const payload = decodeJwt(token);
    const out = { alg: header.alg, kid: header.kid, ...payload };
    if (payload.iat) out.iat = `${payload.iat} (${time(payload.iat)})`;
    if (payload.exp) out.exp = `${payload.exp} (${time(payload.exp)})`;
    if (typeof out.scope === 'string' && out.scope.split(' ').length > 8) {
        const s = out.scope.split(' ');
        out.scope = `${s.length} scopes: ${s.slice(0, 5).join(' ')} …`;
    }
    return out;
}

const title = (text) => console.log(`\n=== ${text} ===`);
const show = (obj) => console.log(JSON.stringify(obj, null, 2));

function masked(body) {
    const out = { ...body };
    for (const k of ['access_token', 'refresh_token', 'id_token']) if (out[k]) out[k] = short(out[k]);
    return out;
}

module.exports = {
    tenant, tokenRequest, clientCredentials, passwordGrant, refreshGrant, mgmt, mgmtToken,
    save, load, short, claims, title, show, masked, time,
};
