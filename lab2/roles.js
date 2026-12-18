// Lab 2 (max): three roles, all assigned to the lab user.
const a = require('../common/auth0');

const ROLES = [
    { name: 'lab-viewer', description: 'Read-only access' },
    { name: 'lab-editor', description: 'Can change own data' },
    { name: 'lab-admin', description: 'Full access to the lab app' },
];

(async () => {
    const t = a.tenant();
    const token = await a.mgmtToken(t);
    const user = a.load(`user_${t.name}.json`);
    if (!user) throw new Error('run lab2/create-user.js first');
    const existing = (await a.mgmt(t, token, 'GET', '/roles')).body;
    const ids = [];
    for (const role of ROLES) {
        let found = existing.find((r) => r.name === role.name);
        if (!found) {
            const r = await a.mgmt(t, token, 'POST', '/roles', role);
            console.log(`POST /api/v2/roles ${role.name}: HTTP ${r.status}`);
            found = r.body;
        } else {
            console.log(`role ${role.name} exists`);
        }
        ids.push(found.id);
    }
    const r = await a.mgmt(t, token, 'POST', `/users/${encodeURIComponent(user.user_id)}/roles`, { roles: ids });
    console.log(`POST /api/v2/users/${user.user_id}/roles: HTTP ${r.status}`);
    a.title(`GET /api/v2/users/${user.user_id}/roles`);
    const list = await a.mgmt(t, token, 'GET', `/users/${encodeURIComponent(user.user_id)}/roles`);
    console.table(list.body.map(({ id, name, description }) => ({ id, name, description })));
    a.save(`roles_${t.name}.json`, Object.fromEntries(ROLES.map((x, i) => [x.name, ids[i]])));
})();
