// Lab 2.2-2.3: create a user with the student's email through POST /api/v2/users.
const a = require('../common/auth0');
const { need } = require('../common/env');

(async () => {
    const t = a.tenant();
    const token = await a.mgmtToken(t);
    const email = need('LAB_USER_EMAIL');
    const user = { email, password: need('LAB_USER_PASSWORD'), connection: t.connection, name: 'Fedorenko Maksym', nickname: 'fedorenko_im32' };
    a.title(`POST https://${t.domain}/api/v2/users  (Authorization: Bearer <client_credentials token>)`);
    a.show({ ...user, password: '********' });
    let { status, body } = await a.mgmt(t, token, 'POST', '/users', user);
    a.title(`Response: HTTP ${status}`);
    if (status === 409) {
        console.log(body.message);
        ({ status, body } = await a.mgmt(t, token, 'GET', `/users-by-email?email=${encodeURIComponent(email)}`));
        a.title(`GET /api/v2/users-by-email: HTTP ${status}`);
        body = body[0];
    }
    if (!body || !body.user_id) {
        a.show(body);
        process.exit(1);
    }
    a.show({ user_id: body.user_id, email: body.email, name: body.name, connection: body.identities?.[0]?.connection, created_at: body.created_at, email_verified: body.email_verified });
    a.save(`user_${t.name}.json`, { user_id: body.user_id, email: body.email });
})();
