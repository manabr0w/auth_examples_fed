// Lab 3 (max): set a new password with PATCH /api/v2/users/{id}, using the client_credentials token.
// Usage: node lab3/change-password.js [--restore]   (--restore sets LAB_USER_PASSWORD back)
const a = require('../common/auth0');
const { need } = require('../common/env');

(async () => {
    const t = a.tenant();
    const restore = process.argv.includes('--restore');
    const oldPass = need(restore ? 'LAB_USER_NEW_PASSWORD' : 'LAB_USER_PASSWORD');
    const newPass = need(restore ? 'LAB_USER_PASSWORD' : 'LAB_USER_NEW_PASSWORD');
    const user = a.load(`user_${t.name}.json`);
    if (!user) throw new Error('run lab2/create-user.js first');
    const token = await a.mgmtToken(t);
    const tc = a.claims(token);
    console.log(`Management token: grant ${tc.gty}, azp ${tc.azp}, exp ${tc.exp}`);

    a.title(`PATCH https://${t.domain}/api/v2/users/${user.user_id}`);
    a.show({ password: '********', connection: t.connection });
    const r = await a.mgmt(t, token, 'PATCH', `/users/${encodeURIComponent(user.user_id)}`, { password: newPass, connection: t.connection });
    a.title(`Response: HTTP ${r.status}`);
    a.show(r.status === 200 ? { user_id: r.body.user_id, email: r.body.email, updated_at: r.body.updated_at } : r.body);
    if (r.status !== 200) process.exit(1);

    a.title('Check: login with the old and the new password');
    const before = await a.passwordGrant(t, user.email, oldPass);
    const after = await a.passwordGrant(t, user.email, newPass);
    console.log(`old password -> HTTP ${before.status} ${before.body.error || 'ok'}${before.body.error_description ? ': ' + before.body.error_description : ''}`);
    console.log(`new password -> HTTP ${after.status} ${after.body.error || 'ok'}`);
})();
