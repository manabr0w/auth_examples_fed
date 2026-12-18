// Lab 3.2: new access token through the refresh_token grant.
const a = require('../common/auth0');

(async () => {
    const t = a.tenant();
    const saved = a.load(`user_tokens_${t.name}.json`);
    if (!saved?.refresh_token) throw new Error('run lab3/user-token.js first');
    const old = a.claims(saved.access_token);
    a.title(`POST https://${t.domain}/oauth/token  (grant_type=refresh_token)`);
    a.show({ grant_type: 'refresh_token', client_id: t.clientId, client_secret: '********', refresh_token: a.short(saved.refresh_token) });
    const { status, body } = await a.refreshGrant(t, saved.refresh_token);
    a.title(`Response: HTTP ${status}`);
    a.show(a.masked(body));
    if (status !== 200) process.exit(1);
    const fresh = a.claims(body.access_token);
    a.title('Old and new access_token');
    console.table({
        old: { token: a.short(saved.access_token), iat: old.iat, exp: old.exp },
        new: { token: a.short(body.access_token), iat: fresh.iat, exp: fresh.exp },
    });
    a.save(`user_tokens_${t.name}.json`, { ...saved, ...body, obtained_at: Math.floor(Date.now() / 1000) });
})();
