// Control client for the RGR network.
// Usage:
//   node rgr/cli.js status | routes <N> | inbox <N>
//   node rgr/cli.js handshake <from> <to> | send <from> <to> <text> | file <from> <to> <path> | broadcast <from> <text>
//   node rgr/cli.js link <X> <Y> down|up | revoke <N> | unrevoke <N>
const fs = require('fs');
const path = require('path');

const topo = JSON.parse(fs.readFileSync(process.env.TOPOLOGY || path.join(__dirname, 'topology.json'), 'utf8'));
const CONTROL = process.env.CONTROL_HOST || '127.0.0.1';
const CA = process.env.CA_URL || topo.ca;

async function call(node, route, body) {
    if (!topo.nodes[node]) throw new Error(`unknown node ${node}`);
    const res = await fetch(`http://${CONTROL}:${topo.nodes[node].control}${route}`, body ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : undefined);
    const data = await res.json();
    if (!res.ok) throw new Error(`${node}${route}: ${data.error}`);
    return data;
}

const show = (o) => console.log(JSON.stringify(o, null, 2));

(async () => {
    const [cmd, x, y, ...rest] = process.argv.slice(2);
    switch (cmd) {
        case 'status': {
            const rows = {};
            for (const n of Object.keys(topo.nodes)) {
                try {
                    const s = await call(n, '/status');
                    rows[n] = { alive_neighbours: s.alive.join(' '), sessions: s.sessions.filter((v) => v.established).map((v) => v.peer).join(' ') || '-', data_pkts_out: s.link.packetsOut, ctrl_pkts_out: s.link.controlOut, bytes_out: s.link.bytesOut, oversize_dropped: s.link.oversize, mtu: s.link.mtu, 'bit/s': s.link.bitrate };
                } catch {
                    rows[n] = { alive_neighbours: 'NOT RUNNING' };
                }
            }
            return console.table(rows);
        }
        case 'routes': {
            const r = await call(x, '/routes');
            return console.table(Object.fromEntries(Object.entries(r.routes).map(([d, v]) => [`${x} -> ${d}`, typeof v === 'string' ? { next_hop: '-', path: v } : v])));
        }
        case 'inbox': return show(await call(x, '/inbox'));
        case 'handshake': return show(await call(x, '/handshake', { to: y }));
        case 'send': return show(await call(x, '/send', { to: y, text: rest.join(' ') }));
        case 'file': {
            const file = rest[0];
            return show(await call(x, '/file', { to: y, name: path.basename(file), content: fs.readFileSync(file).toString('base64') }));
        }
        case 'broadcast': {
            const r = await call(x, '/broadcast', { text: [y, ...rest].join(' ') });
            const tree = Object.entries(r.tree).filter(([, p]) => p).map(([n, p]) => `${p}->${n}`).join('  ');
            return console.log(`broadcast ${r.id} from ${x}; first hop: [${r.children.join(', ')}]; tree: ${tree}`);
        }
        case 'link': {
            const up = rest[0] === 'up';
            await call(x, '/link', { peer: y, up });
            await call(y, '/link', { peer: x, up });
            return console.log(`link ${x}-${y} ${up ? 'up' : 'down'}`);
        }
        case 'revoke':
        case 'unrevoke': {
            const res = await fetch(`${CA}/${cmd}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name: `node-${x}` }) });
            show(await res.json());
            for (const n of Object.keys(topo.nodes)) await call(n, '/reset', { peer: x }).catch(() => {});
            return;
        }
        default:
            console.log(fs.readFileSync(__filename, 'utf8').split('\n').slice(1, 6).join('\n'));
    }
})().catch((e) => {
    console.error(`error: ${e.message}`);
    process.exit(1);
});
