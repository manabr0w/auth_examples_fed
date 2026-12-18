// Lab 3.1: user token through the password (resource owner) grant.
const a = require('../common/auth0');
const { need } = require('../common/env');

(async () => {
    const t = a.tenant();
    const username = need('LAB_USER_EMAIL');
    a.title(`POST https://${t.domain}/oauth/token  (password grant, realm ${t.connection})`);
    a.show({ grant_type: 'http://auth0.com/oauth/grant-type/password-realm', realm: t.connection, username, password: '********', client_id: t.clientId, client_secret: '********', audience: t.audience, scope: 'openid profile email offline_access' });
    const { status, body } = await a.passwordGrant(t, username, need('LAB_USER_PASSWORD'));
    a.title(`Response: HTTP ${status}`);
    a.show(a.masked(body));
    if (status !== 200) process.exit(1);
    a.save(`user_tokens_${t.name}.json`, { ...body, obtained_at: Math.floor(Date.now() / 1000) });
    a.title('Decoded access_token');
    a.show(a.claims(body.access_token));
    a.title('Decoded id_token');
    const id = a.claims(body.id_token);
    a.show({ sub: id.sub, email: id.email, name: id.name, aud: id.aud, iat: id.iat, exp: id.exp });
})();
