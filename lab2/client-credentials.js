// Lab 2.1: Management API token through the client_credentials grant.
const a = require('../common/auth0');

(async () => {
    const t = a.tenant();
    a.title(`POST https://${t.domain}/oauth/token  (grant_type=client_credentials)`);
    a.show({ grant_type: 'client_credentials', client_id: t.clientId, client_secret: '********', audience: t.mgmtAudience });
    const { status, body } = await a.clientCredentials(t);
    a.title(`Response: HTTP ${status}`);
    a.show(a.masked(body));
    if (status !== 200) process.exit(1);
    a.save(`mgmt_${t.name}.json`, { ...body, expires_at: Math.floor(Date.now() / 1000) + body.expires_in });
    a.title('Decoded access_token');
    a.show(a.claims(body.access_token));
})();
