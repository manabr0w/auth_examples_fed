// Lab 2 (max): one login with the given role active. Usage: node lab2/login.js <lab-viewer|lab-editor|lab-admin>
// The user keeps only the chosen role for this login, so each login happens with a different role.
const fs = require('fs');
const path = require('path');
const a = require('../common/auth0');
const { need } = require('../common/env');

(async () => {
    const roleName = process.argv[2];
    const t = a.tenant();
    const token = await a.mgmtToken(t);
    const user = a.load(`user_${t.name}.json`);
    const roles = a.load(`roles_${t.name}.json`);
    if (!roles || !roles[roleName]) throw new Error(`unknown role ${roleName}; run lab2/roles.js first`);
    const uid = encodeURIComponent(user.user_id);

    const others = Object.entries(roles).filter(([n]) => n !== roleName).map(([, id]) => id);
    await a.mgmt(t, token, 'DELETE', `/users/${uid}/roles`, { roles: others });
    await a.mgmt(t, token, 'POST', `/users/${uid}/roles`, { roles: [roles[roleName]] });
    const active = (await a.mgmt(t, token, 'GET', `/users/${uid}/roles`)).body.map((r) => r.name);

    const { status, body } = await a.passwordGrant(t, user.email, need('LAB_USER_PASSWORD'));
    const now = new Date();
    if (status !== 200) {
        console.log(`login failed: HTTP ${status}`, body);
        process.exit(1);
    }
    const id = a.claims(body.id_token);
    const at = a.claims(body.access_token);
    const prof = (await a.mgmt(t, token, 'GET', `/users/${uid}?fields=logins_count,last_login&include_fields=true`)).body;
    const row = {
        time: now.toISOString(),
        user: id.email,
        roles: active.join(','),
        logins_count: prof.logins_count,
        last_login: prof.last_login,
        token_iat: at.iat,
        token_exp: at.exp,
        access_token: a.short(body.access_token),
    };
    a.title(`Login at ${now.toISOString()} with role ${roleName}`);
    a.show(row);
    // RESULTS_DIR=video keeps demo runs out of the log used in the report.
    const file = path.join(process.env.RESULTS_DIR || path.join(__dirname, '..', 'results'), 'lab2', 'logins.jsonl');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, JSON.stringify({ ...row, access_token: undefined }) + '\n');
})();
