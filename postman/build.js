// Generates the Postman collections (v2.1) for labs 1-6 and the RGR, and an environment template.
// Collections hold only {{variables}}: secrets and the user's e-mail live in the Postman environment.
const fs = require('fs');
const path = require('path');

const OUT = __dirname;
const lines = (s) => s.trim().split('\n');
// Shared test helpers, prepended to every test script.
const HELPERS = `const jwtPart = (t, i) => { const s = t.split('.')[i]; return JSON.parse(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4))); };
const json = () => { try { return pm.response.json(); } catch (e) { return {}; } };`;

function req(name, method, url, o = {}) {
    const headers = Object.entries(o.headers || {}).map(([key, value]) => ({ key, value }));
    let body;
    if (o.json !== undefined) {
        headers.push({ key: 'Content-Type', value: 'application/json' });
        body = { mode: 'raw', raw: typeof o.json === 'string' ? o.json : JSON.stringify(o.json, null, 2), options: { raw: { language: 'json' } } };
    }
    const event = [];
    if (o.pre) event.push({ listen: 'prerequest', script: { type: 'text/javascript', exec: lines(o.pre) } });
    if (o.test) event.push({ listen: 'test', script: { type: 'text/javascript', exec: lines(HELPERS + '\n' + o.test) } });
    const item = { name, event, request: { method, header: headers, url, description: o.doc || '' } };
    if (body) item.request.body = body;
    if (o.auth) item.request.auth = o.auth;
    else item.request.auth = { type: 'noauth' };
    if (o.noRedirect) item.protocolProfileBehavior = { followRedirects: false };
    if (o.noCookies) item.protocolProfileBehavior = { ...(item.protocolProfileBehavior || {}), disableCookies: true };
    return item;
}
const folder = (name, description, item) => ({ name, description, item });
const bearer = (v) => ({ type: 'bearer', bearer: [{ key: 'token', value: v, type: 'string' }] });
const basic = (u, p) => ({ type: 'basic', basic: [{ key: 'username', value: u, type: 'string' }, { key: 'password', value: p, type: 'string' }] });
const save = (name, description, item, vars) => {
    const col = {
        info: { name, description, schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json' },
        item,
        variable: (vars || []).map((key) => ({ key, value: '' })),
    };
    const file = path.join(OUT, `${name.replace(/[^A-Za-z0-9]+/g, '_').replace(/_$/, '')}.postman_collection.json`);
    fs.writeFileSync(file, JSON.stringify(col, null, 2) + '\n');
    console.log(path.relative(process.cwd(), file));
};

// Token requests of Auth0, shared by labs 2 and 3. t is 'kpi' or 'own'.
const ccToken = (t) => req(`${t.toUpperCase()}: client credentials token`, 'POST', `https://{{${t}_domain}}/oauth/token`, {
    json: { grant_type: 'client_credentials', client_id: `{{${t}_client_id}}`, client_secret: `{{${t}_client_secret}}`, audience: `https://{{${t}_domain}}/api/v2/` },
    doc: 'Token of the application itself (machine to machine). sub ends with @clients, scope is what the tenant admin granted.',
    test: `
pm.test('HTTP 200', () => pm.response.to.have.status(200));
const b = json(); const p = jwtPart(b.access_token, 1);
pm.collectionVariables.set('${t}_mgmt_token', b.access_token);
console.log('header', jwtPart(b.access_token, 0)); console.log('payload', p);
pm.test('token of the application: sub ends with @clients', () => pm.expect(p.sub).to.match(/@clients$/));
pm.test('grant type client-credentials, 24 h', () => { pm.expect(p.gty).to.eql('client-credentials'); pm.expect(b.expires_in).to.eql(86400); });
pm.test('scope: ' + b.scope, () => pm.expect(b.scope).to.be.a('string'));`,
});
const passwordToken = (t, name, passwordVar, expectOk = true, scope = 'openid profile email') => req(name, 'POST', `https://{{${t}_domain}}/oauth/token`, {
    json: { grant_type: 'http://auth0.com/oauth/grant-type/password-realm', realm: '{{connection}}', username: '{{user_email}}', password: `{{${passwordVar}}}`, client_id: `{{${t}_client_id}}`, client_secret: `{{${t}_client_secret}}`, audience: `{{${t}_audience}}`, scope },
    doc: 'Password grant. password-realm names the connection, so it works on a tenant without a default directory (KPI).',
    test: expectOk ? `
pm.test('HTTP 200', () => pm.response.to.have.status(200));
const b = json(); const p = jwtPart(b.access_token, 1);
pm.collectionVariables.set('${t}_user_token', b.access_token);
if (b.refresh_token) pm.collectionVariables.set('${t}_refresh_token', b.refresh_token);
pm.collectionVariables.set('${t}_user_iat', String(p.iat));
console.log('access token payload', p);
if (b.id_token) console.log('id token payload', jwtPart(b.id_token, 1));
pm.test('token of the user: sub ' + p.sub, () => pm.expect(p.sub).to.match(/^auth0\\|/));
pm.test('grant type password', () => pm.expect(p.gty).to.eql('password'));`
        : `
pm.test('HTTP 403 invalid_grant: this password no longer works', () => { pm.response.to.have.status(403); pm.expect(json().error).to.eql('invalid_grant'); });`,
});
const userByEmail = (t) => req(`${t.toUpperCase()}: find the user by e-mail`, 'GET', `https://{{${t}_domain}}/api/v2/users-by-email?email={{user_email}}`, {
    auth: bearer(`{{${t}_mgmt_token}}`),
    test: `
pm.test('HTTP 200, one user', () => { pm.response.to.have.status(200); pm.expect(json()).to.have.length(1); });
const u = json()[0]; pm.collectionVariables.set('${t}_user_id', u.user_id);
pm.test('user_id ' + u.user_id + ', created ' + u.created_at, () => pm.expect(u.email).to.eql(pm.environment.get('user_email')));`,
});
const createUser = (t) => req(`${t.toUpperCase()}: create the user`, 'POST', `https://{{${t}_domain}}/api/v2/users`, {
    auth: bearer(`{{${t}_mgmt_token}}`),
    json: { email: '{{user_email}}', password: '{{user_password}}', connection: '{{connection}}', name: 'Fedorenko Maksym', nickname: 'fedorenko_im32' },
    doc: 'POST /api/v2/users with the client credentials token. 201 on the first run, 409 when the user already exists.',
    test: `
pm.test('HTTP 201 created, or 409 already exists', () => pm.expect(pm.response.code).to.be.oneOf([201, 409]));
if (pm.response.code === 201) pm.collectionVariables.set('${t}_user_id', json().user_id);`,
});
const patchPassword = (t, name, passwordVar, expect) => req(name, 'PATCH', `https://{{${t}_domain}}/api/v2/users/{{${t}_user_id}}`, {
    auth: bearer(`{{${t}_mgmt_token}}`),
    json: { password: `{{${passwordVar}}}`, connection: '{{connection}}' },
    test: expect === 403 ? `
pm.test('HTTP 403 insufficient_scope: the token has no update:users', () => { pm.response.to.have.status(403); pm.expect(json().errorCode).to.eql('insufficient_scope'); });`
        : `
pm.test('HTTP 200, updated_at ' + json().updated_at, () => pm.response.to.have.status(200));`,
});

// ---------------- Lab 1 ----------------
const loginLecture = (name, varName, extra = '') => req(name, 'POST', '{{app}}/api/login', {
    json: { login: 'Login', password: 'Password' },
    test: `
pm.test('HTTP 200', () => pm.response.to.have.status(200));
pm.collectionVariables.set('${varName}', json().token);
pm.test('token: ' + json().token.slice(0, 40), () => pm.expect(json().token).to.be.a('string'));${extra}`,
});
save('Lab1 Basic Forms Token JWT', 'Lab 1. Each folder needs its own app on :3000: make lab1-basic, make lab1-forms, make lab1-token, make lab1-jwt (or ./tools.sh start <name> ...).', [
    folder('1 Basic auth (make lab1-basic)', '', [
        req('GET / without credentials', 'GET', '{{app}}/', { test: `
pm.test('HTTP 401', () => pm.response.to.have.status(401));
pm.test('WWW-Authenticate: ' + pm.response.headers.get('WWW-Authenticate'), () => pm.expect(pm.response.headers.get('WWW-Authenticate')).to.match(/^Basic/));` }),
        req('GET / DateArt:2408', 'GET', '{{app}}/', { auth: basic('DateArt', '2408'), test: `
pm.test('HTTP 200', () => pm.response.to.have.status(200));
pm.test('Hello DateArt', () => pm.expect(pm.response.text()).to.include('Hello DateArt'));` }),
        req('GET / wrong password', 'GET', '{{app}}/', { auth: basic('DateArt', 'wrong'), test: `
pm.test('HTTP 401', () => pm.response.to.have.status(401));` }),
    ]),
    folder('2 Forms and session cookie (make lab1-forms)', '', [
        req('POST /api/login', 'POST', '{{app}}/api/login', { json: { login: 'Login', password: 'Password' }, noCookies: true, test: `
pm.test('HTTP 200', () => pm.response.to.have.status(200));
const c = pm.response.headers.get('Set-Cookie') || '';
pm.test('Set-Cookie: ' + c, () => pm.expect(c).to.match(/session=.*HttpOnly/));
pm.collectionVariables.set('session', c.match(/session=([^;]+)/)[1]);` }),
        req('GET / with the session cookie', 'GET', '{{app}}/', { headers: { Cookie: 'session={{session}}' }, noCookies: true, test: `
pm.test('HTTP 200, user Username', () => { pm.response.to.have.status(200); pm.expect(json().username).to.eql('Username'); });` }),
        req('GET / with an unknown session', 'GET', '{{app}}/', { headers: { Cookie: 'session=00000000-0000-0000-0000-000000000000' }, noCookies: true, test: `
pm.test('login page instead of data', () => pm.expect(pm.response.text()).to.include('<html'));` }),
    ]),
    folder('3 Token in the Authorization header (make lab1-token)', '', [
        loginLecture('POST /api/login', 'token'),
        req('GET / with the token', 'GET', '{{app}}/', { headers: { Authorization: '{{token}}' }, test: `
pm.test('HTTP 200, user Username', () => { pm.response.to.have.status(200); pm.expect(json().username).to.eql('Username'); });` }),
    ]),
    folder('4 JWT, extended task (make lab1-jwt)', '', [
        loginLecture('POST /api/login', 'jwt', `
console.log('header', jwtPart(json().token, 0)); console.log('payload', jwtPart(json().token, 1));
pm.test('JWT signed with HS256', () => pm.expect(jwtPart(json().token, 0).alg).to.eql('HS256'));
pm.test('payload readable by anyone: ' + JSON.stringify(jwtPart(json().token, 1)), () => pm.expect(jwtPart(json().token, 1).username).to.eql('Username'));`),
        req('GET / with the JWT', 'GET', '{{app}}/', { auth: bearer('{{jwt}}'), test: `
pm.test('HTTP 200, expires_at ' + json().expires_at, () => pm.response.to.have.status(200));` }),
        req('GET / with a forged payload (username Admin)', 'GET', '{{app}}/', {
            auth: bearer('{{forged_jwt}}'),
            pre: `
// Same header and signature, new payload: only the server key could sign it.
const [h, , s] = pm.collectionVariables.get('jwt').split('.');
const p = btoa(JSON.stringify({ username: 'Admin', sub: 'Login', iss: 'token_auth_jwt', exp: 9999999999 })).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
pm.collectionVariables.set('forged_jwt', [h, p, s].join('.'));`,
            test: `
pm.test('HTTP 401 ' + json().reason, () => { pm.response.to.have.status(401); pm.expect(json().reason).to.eql('ERR_JWS_SIGNATURE_VERIFICATION_FAILED'); });`,
        }),
    ]),
], ['session', 'token', 'jwt', 'forged_jwt']);

// ---------------- Lab 2 ----------------
const ROLES = ['lab-viewer', 'lab-editor', 'lab-admin'];
save('Lab2 Client credentials users roles', 'Lab 2. Run the folders in order. The role for the login is the collection variable role (lab-viewer, lab-editor or lab-admin).', [
    folder('1 KPI tenant', 'Settings from the assignment.', [
        ccToken('kpi'),
        createUser('kpi'),
        userByEmail('kpi'),
        req('KPI: create a role (no right to)', 'POST', 'https://{{kpi_domain}}/api/v2/roles', {
            auth: bearer('{{kpi_mgmt_token}}'), json: { name: 'lab-viewer', description: 'Read-only access' },
            test: `
pm.test('HTTP 403: the KPI token has only read:users create:users', () => pm.response.to.have.status(403));`,
        }),
    ]),
    folder('2 Own tenant: user and roles', '', [
        ccToken('own'),
        createUser('own'),
        userByEmail('own'),
        ...ROLES.map((r, i) => req(`OWN: create role ${r}`, 'POST', 'https://{{own_domain}}/api/v2/roles', {
            auth: bearer('{{own_mgmt_token}}'), json: { name: r, description: ['Read-only access', 'Can change own data', 'Full access to the lab app'][i] },
            test: `
pm.test('HTTP 200 created, or 409 already exists', () => pm.expect(pm.response.code).to.be.oneOf([200, 409]));`,
        })),
        req('OWN: list roles', 'GET', 'https://{{own_domain}}/api/v2/roles', {
            auth: bearer('{{own_mgmt_token}}'),
            test: `
pm.test('HTTP 200', () => pm.response.to.have.status(200));
const ids = {}; for (const r of json()) ids[r.name] = r.id;
pm.collectionVariables.set('role_ids', JSON.stringify(ids));
pm.test('roles: ' + Object.keys(ids).join(', '), () => ${JSON.stringify(ROLES)}.forEach((r) => pm.expect(ids).to.have.property(r)));`,
        }),
        req('OWN: assign all three roles', 'POST', 'https://{{own_domain}}/api/v2/users/{{own_user_id}}/roles', {
            auth: bearer('{{own_mgmt_token}}'), json: '{ "roles": {{all_role_ids}} }',
            pre: `
const ids = JSON.parse(pm.collectionVariables.get('role_ids'));
pm.collectionVariables.set('all_role_ids', JSON.stringify(${JSON.stringify(ROLES)}.map((r) => ids[r])));`,
            test: `
pm.test('HTTP 204', () => pm.response.to.have.status(204));`,
        }),
    ]),
    folder('3 Login with one active role', 'Set the collection variable role first. Repeat the folder for every login.', [
        req('OWN: remove the other roles', 'DELETE', 'https://{{own_domain}}/api/v2/users/{{own_user_id}}/roles', {
            auth: bearer('{{own_mgmt_token}}'), json: '{ "roles": {{other_role_ids}} }',
            pre: `
const ids = JSON.parse(pm.collectionVariables.get('role_ids'));
const role = pm.collectionVariables.get('role') || 'lab-viewer';
pm.collectionVariables.set('role', role);
pm.collectionVariables.set('other_role_ids', JSON.stringify(Object.keys(ids).filter((r) => r !== role).map((r) => ids[r])));
pm.collectionVariables.set('role_id', JSON.stringify([ids[role]]));`,
            test: `
pm.test('HTTP 204', () => pm.response.to.have.status(204));`,
        }),
        req('OWN: add the role for this login', 'POST', 'https://{{own_domain}}/api/v2/users/{{own_user_id}}/roles', {
            auth: bearer('{{own_mgmt_token}}'), json: '{ "roles": {{role_id}} }',
            test: `
pm.test('HTTP 204, role ' + pm.collectionVariables.get('role'), () => pm.response.to.have.status(204));`,
        }),
        req('OWN: the user has exactly one role', 'GET', 'https://{{own_domain}}/api/v2/users/{{own_user_id}}/roles', {
            auth: bearer('{{own_mgmt_token}}'),
            test: `
pm.test('one active role: ' + json().map((r) => r.name).join(', '), () => { pm.expect(json()).to.have.length(1); pm.expect(json()[0].name).to.eql(pm.collectionVariables.get('role')); });`,
        }),
        passwordToken('own', 'OWN: login (password grant)', 'user_password'),
        req('OWN: logins_count and last_login', 'GET', 'https://{{own_domain}}/api/v2/users/{{own_user_id}}?fields=email,logins_count,last_login', {
            auth: bearer('{{own_mgmt_token}}'),
            test: `
pm.test('HTTP 200', () => pm.response.to.have.status(200));
pm.test('logins_count ' + json().logins_count + ', last_login ' + json().last_login + ', role ' + pm.collectionVariables.get('role'), () => pm.expect(json().logins_count).to.be.above(0));`,
        }),
    ]),
], ['kpi_mgmt_token', 'kpi_user_id', 'own_mgmt_token', 'own_user_id', 'own_user_token', 'own_user_iat', 'role_ids', 'all_role_ids', 'other_role_ids', 'role_id', 'role']);

// ---------------- Lab 3 ----------------
save('Lab3 User token refresh password', 'Lab 3. The user from lab 2. Folder 2 changes the password and sets it back.', [
    folder('1 KPI: user token and refresh', '', [
        passwordToken('kpi', 'KPI: user token (password grant)', 'user_password', true, 'openid profile email offline_access'),
        req('KPI: new token with the refresh token', 'POST', 'https://{{kpi_domain}}/oauth/token', {
            json: { grant_type: 'refresh_token', client_id: '{{kpi_client_id}}', client_secret: '{{kpi_client_secret}}', refresh_token: '{{kpi_refresh_token}}' },
            pre: `
// iat has a precision of one second: wait so that the new token is visibly newer.
setTimeout(() => {}, 2000);`,
            test: `
pm.test('HTTP 200', () => pm.response.to.have.status(200));
const b = json(); const p = jwtPart(b.access_token, 1);
const oldIat = Number(pm.collectionVariables.get('kpi_user_iat'));
pm.test('new token: iat ' + new Date(p.iat * 1000).toISOString() + ' after ' + new Date(oldIat * 1000).toISOString(), () => pm.expect(p.iat).to.be.above(oldIat));
pm.test('different token, same user ' + p.sub, () => pm.expect(b.access_token).to.not.eql(pm.collectionVariables.get('kpi_user_token')));`,
        }),
        ccToken('kpi'),
        userByEmail('kpi'),
        patchPassword('kpi', 'KPI: change the password (no right to)', 'user_new_password', 403),
    ]),
    folder('2 Own tenant: change the password and set it back', '', [
        ccToken('own'),
        userByEmail('own'),
        patchPassword('own', 'OWN: change the password', 'user_new_password', 200),
        passwordToken('own', 'OWN: login with the old password', 'user_password', false),
        passwordToken('own', 'OWN: login with the new password', 'user_new_password'),
        patchPassword('own', 'OWN: set the original password back', 'user_password', 200),
        passwordToken('own', 'OWN: login with the original password', 'user_password'),
    ]),
], ['kpi_user_token', 'kpi_refresh_token', 'kpi_user_iat', 'kpi_mgmt_token', 'kpi_user_id', 'own_mgmt_token', 'own_user_id', 'own_user_token', 'own_user_iat']);

// ---------------- Labs 4 and 5 ----------------
const appLogin = (extra = '') => req('POST /api/login', 'POST', '{{app}}/api/login', {
    json: { login: '{{user_email}}', password: '{{user_password}}' },
    test: `
pm.test('HTTP 200, expires in ' + json().expires_in + ' s', () => pm.response.to.have.status(200));
pm.collectionVariables.set('app_token', json().token);${extra}`,
});
const appCommon = (rejectReq) => [
    req('POST /api/login with a wrong password', 'POST', '{{app}}/api/login', {
        json: { login: '{{user_email}}', password: 'wrong-password' },
        test: `
pm.test('HTTP 401 ' + json().error, () => pm.response.to.have.status(401));`,
    }),
    null,
    req('GET / with the token', 'GET', '{{app}}/', { auth: bearer('{{app_token}}'), test: `
pm.test('HTTP 200, ' + json().username + ', token expires ' + new Date(json().token_expires_at * 1000).toLocaleTimeString(), () => pm.response.to.have.status(200));` }),
    rejectReq,
];
save('Lab4 Auth0 login register refresh', 'Lab 4. Start: REFRESH_BEFORE=295 ./tools.sh start lab4 node lab4/index.js (the token lives 300 s, so the refresh request sees it after a few seconds).', [
    ...appCommon(req('GET / with a made-up token', 'GET', '{{app}}/', { auth: bearer('abc.def.ghi'), test: `
pm.test('HTTP 401 ' + json().error, () => pm.response.to.have.status(401));` })).map((x) => x || appLogin(`
console.log('access token payload', jwtPart(json().token, 1));`)),
    req('GET / a few seconds later: refreshed by the server', 'GET', '{{app}}/', {
        auth: bearer('{{app_token}}'),
        pre: `
// Waits until fewer than REFRESH_BEFORE seconds are left.
setTimeout(() => {}, 6000);`,
        test: `
pm.test('HTTP 200', () => pm.response.to.have.status(200));
const fresh = pm.response.headers.get('X-Access-Token');
pm.test('new token in X-Access-Token, expires ' + new Date(Number(pm.response.headers.get('X-Token-Exp')) * 1000).toLocaleTimeString(), () => pm.expect(fresh).to.be.a('string'));
if (fresh) pm.collectionVariables.set('app_token', fresh);`,
    }),
    req('POST /api/register', 'POST', '{{app}}/api/register', {
        json: { login: '{{reg_email}}', password: '{{reg_password}}', name: 'Postman demo user' },
        pre: `
// A new throwaway user on every run.
pm.collectionVariables.set('reg_email', 'lab-pm-' + Date.now().toString(36) + '@example.com');
pm.collectionVariables.set('reg_password', 'Pm-' + Math.random().toString(36).slice(2, 12) + '-A9');`,
        test: `
pm.test('HTTP 200: user ' + pm.collectionVariables.get('reg_email') + ' created and logged in', () => pm.response.to.have.status(200));
pm.collectionVariables.set('app_token', json().token);`,
    }),
    req('POST /api/logout', 'POST', '{{app}}/api/logout', { auth: bearer('{{app_token}}'), test: `
pm.test('HTTP 204: refresh token revoked', () => pm.response.to.have.status(204));` }),
], ['app_token', 'reg_email', 'reg_password']);

save('Lab5 JWT signature and JWE', 'Lab 5. Start: ./tools.sh start lab5 node lab5/index.js', [
    req('GET the tenant certificate /pem', 'GET', 'https://{{own_domain}}/pem', { test: `
pm.test('HTTP 200, X.509 certificate with the public key', () => { pm.response.to.have.status(200); pm.expect(pm.response.text()).to.include('BEGIN CERTIFICATE'); });` }),
    ...appCommon(req('GET / with the JWE tag changed', 'GET', '{{app}}/', {
        auth: bearer('{{tampered_jwe}}'),
        pre: `
const t = pm.collectionVariables.get('app_token');
pm.collectionVariables.set('tampered_jwe', t.slice(0, -6) + 'AAAAAA');`,
        test: `
pm.test('HTTP 401 ' + json().reason, () => { pm.response.to.have.status(401); pm.expect(json().reason).to.eql('ERR_JWE_DECRYPTION_FAILED'); });`,
    })).map((x) => x || appLogin(`
const parts = json().token.split('.');
pm.test('JWE: ' + parts.length + ' parts', () => pm.expect(parts).to.have.length(5));
pm.test('header ' + JSON.stringify(jwtPart(json().token, 0)), () => pm.expect(jwtPart(json().token, 0)).to.include({ alg: 'dir', enc: 'A256GCM' }));`)),
    req('POST /api/logout', 'POST', '{{app}}/api/logout', { auth: bearer('{{app_token}}'), test: `
pm.test('HTTP 204', () => pm.response.to.have.status(204));` }),
], ['app_token', 'tampered_jwe']);

// ---------------- Lab 6 ----------------
const authCode = {
    type: 'oauth2',
    oauth2: Object.entries({
        grant_type: 'authorization_code', authUrl: 'https://{{own_domain}}/authorize', accessTokenUrl: 'https://{{own_domain}}/oauth/token',
        clientId: '{{own_client_id}}', clientSecret: '{{own_client_secret}}', scope: 'openid profile email', state: '{{$guid}}',
        redirect_uri: 'https://oauth.pstmn.io/v1/callback', useBrowser: false, client_authentication: 'body', tokenName: 'auth0-code-flow',
        authRequestParams: [{ key: 'audience', value: '{{own_audience}}', enabled: true, send_as: 'request_url' }], addTokenTo: 'header',
    }).map(([key, value]) => ({ key, value, type: typeof value === 'string' ? 'string' : 'any' })),
};
save('Lab6 Authorization code flow', 'Lab 6. Start: ./tools.sh start lab6 node lab6/index.js. Folder 2 runs the whole code flow inside Postman (Auth tab -> Get New Access Token); it needs https://oauth.pstmn.io/v1/callback in Allowed Callback URLs of the Auth0 application.', [
    folder('1 The app on localhost:3000', '', [
        req('GET /login: redirect to /authorize', 'GET', '{{app}}/login', { noRedirect: true, test: `
pm.test('HTTP 302', () => pm.response.to.have.status(302));
// The script sandbox has no URL class, so the query string is split by hand.
const loc = pm.response.headers.get('Location');
const [base, qs] = loc.split('?');
const q = Object.fromEntries(qs.split('&').map((kv) => kv.split('=').map(decodeURIComponent)));
console.log('Location', loc);
pm.test('to ' + base, () => pm.expect(base.endsWith('/authorize')).to.eql(true));
pm.test('response_type=code, response_mode=query, redirect_uri ' + q.redirect_uri, () => { pm.expect(q.response_type).to.eql('code'); pm.expect(q.response_mode).to.eql('query'); });
const c = pm.response.headers.get('Set-Cookie') || '';
pm.test('state ' + q.state + ' also in an HttpOnly cookie', () => pm.expect(c).to.include('oauth_state=' + q.state).and.to.include('HttpOnly'));
pm.collectionVariables.set('state', q.state);` }),
        req('GET /?code=…&state=forged', 'GET', '{{app}}/?code=abc&state=forged', { noCookies: true, test: `
pm.test('HTTP 400 ' + pm.response.text(), () => pm.response.to.have.status(400));` }),
        req('GET /?code=forged&state=<right state>', 'GET', '{{app}}/?code=forged&state={{state}}', { headers: { Cookie: 'oauth_state={{state}}' }, noCookies: true, test: `
pm.test('HTTP 401 ' + pm.response.text() + ': Auth0 refused the code', () => pm.response.to.have.status(401));` }),
    ]),
    folder('2 Code flow in Postman (optional)', 'Auth tab -> Get New Access Token -> log in on the Auth0 page -> Use Token, then Send.', [
        req('GET /userinfo with the token from the code flow', 'GET', 'https://{{own_domain}}/userinfo', { auth: authCode, test: `
pm.test('HTTP 200, user ' + json().email, () => pm.response.to.have.status(200));` }),
    ]),
], ['state']);

// ---------------- RGR ----------------
const node = (n) => `{{rgr_host}}:${7000 + 'ABCDEF'.indexOf(n) + 1}`;
const nreq = (name, n, method, route, o = {}) => req(name, method, `http://${node(n)}${route}`, o);
const route = (n, label, expectPath) => nreq(`${n}: routing table${label}`, n, 'GET', '/routes', { test: `
pm.test('HTTP 200', () => pm.response.to.have.status(200));
const r = json().routes;
Object.entries(r).forEach(([d, v]) => pm.test('${n} -> ' + d + ': ' + (v.path || v), () => pm.expect(v).to.not.eql('unreachable')));
pm.test('${n} -> F goes ${expectPath}', () => pm.expect(r.F.path).to.eql('${expectPath}'));` });
save('RGR Secure channel over the network', 'RGR. Start the network first: make rgr-up (stop: make rgr-down). Ports: CA 4000, nodes A-F 7001-7006.', [
    folder('1 CA and network', '', [
        req('CA: root certificate', 'GET', '{{rgr_ca}}/root.pem', { test: `
pm.test('HTTP 200, PEM of RGR Root CA', () => { pm.response.to.have.status(200); pm.expect(pm.response.text()).to.include('BEGIN CERTIFICATE'); });` }),
        req('CA: certificate of node-F', 'GET', '{{rgr_ca}}/cert/node-F', { test: `
pm.test('HTTP 200, certificate of node-F', () => pm.response.to.have.status(200));` }),
        nreq('A: status', 'A', 'GET', '/status', { test: `
pm.test('HTTP 200', () => pm.response.to.have.status(200));
console.log(json());` }),
        route('A', '', 'A>C>E>F'),
    ]),
    folder('2 Handshake, chat, file, broadcast', '', [
        nreq('A -> F: handshake', 'A', 'POST', '/handshake', { json: { to: 'F' }, test: `
pm.test('HTTP 200', () => pm.response.to.have.status(200));
pm.test('handshake with F over ' + json().path.join('>') + ' in ' + json().ms + ' ms', () => pm.expect(json().peer).to.eql('F'));` }),
        nreq('A -> F: chat message', 'A', 'POST', '/send', { json: { to: 'F', text: 'Hello F, this is A from Postman' }, test: `
pm.test('HTTP 200, delivered in ' + json().delivered_ms + ' ms, ' + json().packets + ' packets', () => pm.response.to.have.status(200));
pm.test('F confirmed the SHA-256 of the text', () => pm.expect(json().ack_hash_ok).to.eql(true));` }),
        nreq('F: inbox', 'F', 'GET', '/inbox', { test: `
pm.test('the message is in the inbox of F', () => pm.expect(JSON.stringify(json())).to.include('Hello F, this is A from Postman'));` }),
        nreq('A -> F: file 4200 bytes', 'A', 'POST', '/file', {
            json: { to: 'F', name: 'postman_report.txt', content: '{{file_b64}}' },
            pre: `
pm.collectionVariables.set('file_b64', btoa('RGR secure file transfer test line\\n'.repeat(120)));`,
            test: `
pm.test('HTTP 200, ' + json().size + ' bytes, ' + json().packets_first_hop + ' packets, ' + json().delivered_ms + ' ms', () => pm.response.to.have.status(200));
pm.test('SHA-256 of sender and receiver match', () => pm.expect(json().match).to.eql(true));` }),
        nreq('B: signed broadcast', 'B', 'POST', '/broadcast', { json: { text: 'Hello all from Postman' }, test: `
pm.test('HTTP 200', () => pm.response.to.have.status(200));
console.log(json());` }),
    ]),
    folder('3 Link C-E down and up', '', [
        nreq('C: link to E down', 'C', 'POST', '/link', { json: { peer: 'E', up: false }, test: `pm.test('HTTP 200', () => pm.response.to.have.status(200));` }),
        nreq('E: link to C down', 'E', 'POST', '/link', { json: { peer: 'C', up: false }, test: `pm.test('HTTP 200', () => pm.response.to.have.status(200));` }),
        { ...route('A', ' after the failure', 'A>B>D>E>F'), event: [{ listen: 'prerequest', script: { type: 'text/javascript', exec: ['// Neighbours notice the silence and flood the new link state.', 'setTimeout(() => {}, 8000);'] } }, ...route('A', '', 'A>B>D>E>F').event] },
        nreq('A -> F: message over the new path', 'A', 'POST', '/send', { json: { to: 'F', text: 'After the C-E failure' }, test: `
pm.test('delivered, hash confirmed, ' + json().delivered_ms + ' ms', () => pm.expect(json().ack_hash_ok).to.eql(true));` }),
        nreq('C: link to E up', 'C', 'POST', '/link', { json: { peer: 'E', up: true }, test: `pm.test('HTTP 200', () => pm.response.to.have.status(200));` }),
        nreq('E: link to C up', 'E', 'POST', '/link', { json: { peer: 'C', up: true }, test: `pm.test('HTTP 200', () => pm.response.to.have.status(200));` }),
    ]),
    folder('4 Revoked certificate', '', [
        req('CA: revoke node-F', 'POST', '{{rgr_ca}}/revoke', { json: { name: 'node-F' }, test: `
pm.test('HTTP 200, revoked ' + JSON.stringify(json().revoked), () => pm.response.to.have.status(200));` }),
        nreq('B: forget sessions with F', 'B', 'POST', '/reset', { json: { peer: 'F' }, test: `pm.test('HTTP 200', () => pm.response.to.have.status(200));` }),
        nreq('B -> F: handshake is refused', 'B', 'POST', '/handshake', { json: { to: 'F' }, test: `
pm.test('HTTP 500: ' + json().error, () => { pm.response.to.have.status(500); pm.expect(json().error).to.include('revoked'); });` }),
        req('CA: restore node-F', 'POST', '{{rgr_ca}}/unrevoke', { json: { name: 'node-F' }, test: `
pm.test('HTTP 200, revoked ' + JSON.stringify(json().revoked), () => pm.response.to.have.status(200));` }),
        nreq('B -> F: handshake works again', 'B', 'POST', '/handshake', { json: { to: 'F' }, test: `
pm.test('HTTP 200, path ' + (json().path || []).join('>'), () => pm.response.to.have.status(200));` }),
    ]),
], ['file_b64']);

// Environment template: fill in Postman; secrets only as Current value.
const env = {
    name: 'security-labs',
    values: [
        ['app', 'http://localhost:3000'], ['connection', 'Username-Password-Authentication'],
        ['kpi_domain', 'kpi.eu.auth0.com'], ['kpi_client_id', 'JIvCO5c2IBHlAe2patn6l6q5H35qxti0'], ['kpi_client_secret', '', 'secret'], ['kpi_audience', 'https://kpi.eu.auth0.com/api/v2/'],
        ['own_domain', ''], ['own_client_id', ''], ['own_client_secret', '', 'secret'], ['own_audience', 'https://security-labs-api'],
        ['user_email', ''], ['user_password', '', 'secret'], ['user_new_password', '', 'secret'],
        ['rgr_host', '127.0.0.1'], ['rgr_ca', 'http://127.0.0.1:4000'],
    ].map(([key, value, type]) => ({ key, value, type: type || 'default', enabled: true })),
    _postman_variable_scope: 'environment',
};
if (require.main === module) {
    fs.writeFileSync(path.join(OUT, 'security-labs.postman_environment.json'), JSON.stringify(env, null, 2) + '\n');
    console.log('postman/security-labs.postman_environment.json');
}
module.exports = { env };
