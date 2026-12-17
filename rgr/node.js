// RGR node: link-state routing over a partial mesh, TLS-like handshake with any other node,
// encrypted chat and file transfer, signed broadcast along the shortest-path tree.
// Run: NODE_ID=A node rgr/node.js   (TOPOLOGY, CA_URL, CERT, MTU, BITRATE, HOST_<ID>, CONTROL_HOST are optional)
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');
const { Link } = require('./lib/link');
const tls = require('./lib/tls');

const ID = process.env.NODE_ID;
const topo = JSON.parse(fs.readFileSync(process.env.TOPOLOGY || path.join(__dirname, 'topology.json'), 'utf8'));
if (!topo.nodes[ID]) throw new Error(`unknown NODE_ID ${ID}`);
const CA = process.env.CA_URL || topo.ca;
const PKI = process.env.PKI_DIR || path.join(__dirname, 'pki');
const CERT = process.env.CERT || `node-${ID}`;
const certPem = fs.readFileSync(path.join(PKI, `${CERT}.pem`), 'utf8');
const privateKey = crypto.createPrivateKey(fs.readFileSync(path.join(PKI, `${CERT}.key`)));
const INBOX = path.join(process.env.RECEIVED_DIR || path.join(__dirname, 'received'), `node-${ID}`);
const HELLO_MS = 1000;
const DEAD_MS = 6000;

const t0 = Date.now();
const log = (...a) => console.log(new Date().toISOString().slice(11, 23), `[${ID}]`, ...a);

const neighbourIds = topo.links.filter((l) => l.includes(ID)).map((l) => (l[0] === ID ? l[1] : l[0])).sort();
const link = new Link({
    id: ID,
    port: topo.nodes[ID].port,
    mtu: Number(process.env.MTU || topo.mtu),
    bitrate: Number(process.env.BITRATE || topo.bitrate),
    neighbours: Object.fromEntries(neighbourIds.map((n) => [n, { host: process.env[`HOST_${n}`] || topo.nodes[n].host, port: topo.nodes[n].port }])),
});

// ---------- routing (link state) ----------
const lastHello = {};
let alive = [];
const lsdb = {};
let seq = 0;
let nextHop = {};
let parentFromMe = {};

function originate() {
    seq += 1;
    lsdb[ID] = { seq, nbrs: alive };
    flood({ k: 'lsa', origin: ID, seq, nbrs: alive }, null);
    recompute();
}

function flood(lsa, except) {
    for (const n of alive) if (n !== except) link.sendNow(n, lsa);
}

// Shortest paths by hop count; a link counts only if both ends report it. Ties go to the smaller id,
// so every node builds the same tree for the same source.
function bfs(src) {
    const parent = { [src]: null };
    const order = [src];
    for (let i = 0; i < order.length; i++) {
        const u = order[i];
        for (const v of (lsdb[u]?.nbrs || []).slice().sort()) {
            if (parent[v] !== undefined || !(lsdb[v]?.nbrs || []).includes(u)) continue;
            parent[v] = u;
            order.push(v);
        }
    }
    return parent;
}

function pathTo(dst, parent = parentFromMe) {
    if (parent[dst] === undefined) return null;
    const p = [];
    for (let v = dst; v !== null; v = parent[v]) p.unshift(v);
    return p;
}

function recompute() {
    parentFromMe = bfs(ID);
    const table = {};
    for (const dst of Object.keys(parentFromMe)) if (dst !== ID) table[dst] = pathTo(dst)[1];
    const before = JSON.stringify(nextHop);
    nextHop = table;
    if (JSON.stringify(nextHop) !== before) {
        log('routes:', Object.keys(topo.nodes).filter((d) => d !== ID).map((d) => (nextHop[d] ? `${d} via ${nextHop[d]} (${pathTo(d).length - 1} hops)` : `${d} unreachable`)).join(', '));
    }
}

setInterval(() => { for (const n of neighbourIds) link.sendNow(n, { k: 'hello' }); }, HELLO_MS);
setInterval(() => {
    const now = Date.now();
    const current = neighbourIds.filter((n) => now - (lastHello[n] || 0) < DEAD_MS);
    if (current.join() !== alive.join()) {
        const up = current.filter((n) => !alive.includes(n));
        const down = alive.filter((n) => !current.includes(n));
        if (up.length) log(`neighbour up: ${up.join(', ')}`);
        // Database exchange: a neighbour that has just come up gets every LSA this node knows.
        for (const n of up) for (const [origin, e] of Object.entries(lsdb)) link.sendNow(n, { k: 'lsa', origin, seq: e.seq, nbrs: e.nbrs });
        if (down.length) log(`neighbour DOWN: ${down.join(', ')}`);
        alive = current;
        originate();
    }
}, 300);
setInterval(originate, 15000);

// ---------- network layer ----------
function sendNet(dst, type, body) {
    return route({ k: 'net', src: ID, dst, ttl: 16, type, body });
}

function route(m) {
    if (m.dst === ID) return deliver(m);
    const nh = nextHop[m.dst];
    if (!nh) {
        log(`no route to ${m.dst}, ${m.type} from ${m.src} dropped`);
        return null;
    }
    m.ttl -= 1;
    if (m.ttl <= 0) return null;
    const packets = link.send(nh, m);
    if (m.src !== ID) log(`forward ${m.type}${m.body?.type ? `/${m.body.type}` : ''} ${m.src}->${m.dst} to ${nh} (${packets} packets)`);
    return { via: nh, packets };
}

link.on('message', (from, m) => {
    if (m.k === 'hello') {
        lastHello[from] = Date.now();
    } else if (m.k === 'lsa') {
        if (!lsdb[m.origin] || m.seq > lsdb[m.origin].seq) {
            lsdb[m.origin] = { seq: m.seq, nbrs: m.nbrs };
            flood(m, from);
            recompute();
        }
    } else if (m.k === 'net') {
        route(m);
    } else if (m.k === 'bcast') {
        onBroadcast(from, m);
    }
});

// ---------- handshake and sessions ----------
const sessions = new Map();
const waiters = new Map();
const inbox = [];

async function caVerify(pem, name) {
    const res = await fetch(`${CA}/verify`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ pem, name, asker: `node-${ID}` }) });
    return res.json();
}

let rootCert;
async function loadRoot() {
    for (;;) {
        try {
            rootCert = new crypto.X509Certificate(await (await fetch(`${CA}/root.pem`)).text());
            return log(`root CA loaded: ${rootCert.subject.replace(/\n/g, ', ')}`);
        } catch {
            await new Promise((r) => setTimeout(r, 1000));
        }
    }
}

const HS_RETRY_MS = Number(process.env.HS_RETRY_MS || 15000);
const HS_ATTEMPTS = 3;

function handshake(peer) {
    if (sessions.get(peer)?.established) return Promise.resolve({ peer, reused: true });
    if (!pathTo(peer)) return Promise.reject(new Error(`no route to ${peer}`));
    return new Promise((resolve, reject) => {
        let attempt = 0;
        let timer;
        // A lost hello (no route yet, link down) is sent again with fresh randoms.
        const start = () => {
            attempt += 1;
            if (attempt > HS_ATTEMPTS) {
                waiters.delete(`hs:${peer}`);
                sessions.delete(peer);
                return reject(new Error(`handshake timeout after ${HS_ATTEMPTS} attempts`));
            }
            const s = { role: 'client', clientRandom: tls.random(), transcript: [], started: Date.now(), path: pathTo(peer), attempt };
            sessions.set(peer, s);
            const hello = { type: 'client_hello', random: s.clientRandom.toString('hex') };
            s.transcript.push(JSON.stringify(hello));
            sendNet(peer, 'hs', hello);
            log(`1. client hello -> ${peer}, random ${hello.random.slice(0, 16)}…, path ${(s.path || ['?']).join('>')}${attempt > 1 ? `, attempt ${attempt}` : ''}`);
            timer = setTimeout(start, HS_RETRY_MS);
        };
        waiters.set(`hs:${peer}`, {
            resolve: (v) => { clearTimeout(timer); resolve(v); },
            reject: (e) => { clearTimeout(timer); reject(e); },
            progress: () => { clearTimeout(timer); timer = setTimeout(start, HS_RETRY_MS * 3); },
        });
        start();
    });
}

function fail(peer, reason, notify) {
    log(`handshake with ${peer} ABORTED: ${reason}`);
    sessions.delete(peer);
    if (notify) sendNet(peer, 'alert', { reason });
    waiters.get(`hs:${peer}`)?.reject(new Error(reason));
    waiters.delete(`hs:${peer}`);
}

function establish(peer, s) {
    s.established = true;
    s.sendSeq = 0;
    s.recvSeq = 0;
    const ms = Date.now() - s.started;
    log(`7. handshake with ${peer} COMPLETE in ${ms} ms, secure channel up (AES-256-GCM)`);
    waiters.get(`hs:${peer}`)?.resolve({ peer, ms, path: s.path || pathTo(peer), role: s.role, attempt: s.attempt });
    waiters.delete(`hs:${peer}`);
}

async function onHandshake(peer, b) {
    let s = sessions.get(peer);
    if (b.type === 'client_hello') {
        s = { role: 'server', clientRandom: Buffer.from(b.random, 'hex'), serverRandom: tls.random(), transcript: [JSON.stringify(b)], started: Date.now() };
        sessions.set(peer, s);
        const reply = { type: 'server_hello', random: s.serverRandom.toString('hex'), certificate: certPem };
        s.transcript.push(JSON.stringify(reply));
        const r = sendNet(peer, 'hs', reply);
        log(`2. client hello from ${peer}; server hello + certificate ${CERT} -> ${peer} (${Buffer.byteLength(JSON.stringify(reply))} bytes, ${r?.packets} packets to ${r?.via})`);
    } else if (b.type === 'server_hello' && s?.role === 'client') {
        s.transcript.push(JSON.stringify(b));
        s.serverRandom = Buffer.from(b.random, 'hex');
        waiters.get(`hs:${peer}`)?.progress();
        const cert = new crypto.X509Certificate(b.certificate);
        log(`2. server hello from ${peer}, random ${b.random.slice(0, 16)}…, certificate ${cert.subject.replace(/\n/g, ', ')}`);
        const verdict = await caVerify(b.certificate, `node-${peer}`);
        const local = cert.checkIssued(rootCert) && cert.verify(rootCert.publicKey);
        if (!verdict.valid || !local) return fail(peer, `certificate rejected: ${verdict.reason || 'not signed by the root'}`, true);
        log(`3. CA: certificate of node-${peer} VALID (issuer ${verdict.issuer}, serial ${verdict.serial}, to ${verdict.valid_to})`);
        const premaster = tls.newPremaster();
        const kx = { type: 'key_exchange', encrypted_premaster: tls.encryptPremaster(cert.publicKey, premaster).toString('base64') };
        s.transcript.push(JSON.stringify(kx));
        sendNet(peer, 'hs', kx);
        log(`4. premaster ${premaster.toString('hex').slice(0, 16)}… encrypted with ${peer}'s public key (RSA-OAEP, 256 bytes)`);
        s.keys = tls.deriveKeys(premaster, s.clientRandom, s.serverRandom);
        Object.assign(s, { sendKey: s.keys.clientKey, recvKey: s.keys.serverKey });
        log(`5. session keys derived: client_write ${s.keys.clientKey.toString('hex').slice(0, 12)}…, server_write ${s.keys.serverKey.toString('hex').slice(0, 12)}…`);
        const vd = tls.verifyData(s.keys.master, 'client finished', s.transcript.join('')).toString('hex');
        sendNet(peer, 'hs', { type: 'finished', record: tls.seal(s.sendKey, 0, `${ID}>${peer}`, JSON.stringify({ text: 'ready', verify_data: vd })) });
        log('6. "ready" sent, encrypted with the session key');
    } else if (b.type === 'key_exchange' && s?.role === 'server') {
        s.transcript.push(JSON.stringify(b));
        const premaster = tls.decryptPremaster(privateKey, Buffer.from(b.encrypted_premaster, 'base64'));
        s.keys = tls.deriveKeys(premaster, s.clientRandom, s.serverRandom);
        Object.assign(s, { sendKey: s.keys.serverKey, recvKey: s.keys.clientKey });
        log(`4. premaster from ${peer} decrypted: ${premaster.toString('hex').slice(0, 16)}…; 5. same session keys: client_write ${s.keys.clientKey.toString('hex').slice(0, 12)}…`);
    } else if (b.type === 'finished' && s?.keys) {
        let plain;
        try {
            plain = JSON.parse(tls.open(s.recvKey, b.record, `${peer}>${ID}`));
        } catch {
            return fail(peer, '"ready" cannot be decrypted: keys differ', true);
        }
        const label = s.role === 'server' ? 'client finished' : 'server finished';
        if (plain.verify_data !== tls.verifyData(s.keys.master, label, s.transcript.join('')).toString('hex')) return fail(peer, 'handshake transcript mismatch', true);
        log(`6. "${plain.text}" from ${peer} decrypted, transcript hash matches`);
        if (s.role === 'server') {
            const vd = tls.verifyData(s.keys.master, 'server finished', s.transcript.join('')).toString('hex');
            sendNet(peer, 'hs', { type: 'finished', record: tls.seal(s.sendKey, 0, `${ID}>${peer}`, JSON.stringify({ text: 'ready', verify_data: vd })) });
            log('6. "ready" sent back');
        }
        establish(peer, s);
    }
}

function sendSecure(peer, payload) {
    const s = sessions.get(peer);
    if (!s?.established) throw new Error(`no secure session with ${peer}`);
    s.sendSeq += 1;
    const record = tls.seal(s.sendKey, s.sendSeq, `${ID}>${peer}`, Buffer.from(JSON.stringify(payload)));
    const r = sendNet(peer, 'data', record);
    return { seq: s.sendSeq, bytes: Buffer.byteLength(JSON.stringify(record)), packets: r?.packets, record };
}

function waitAck(peer, seq) {
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => { waiters.delete(`ack:${peer}:${seq}`); reject(new Error('no acknowledgement')); }, 120000);
        waiters.set(`ack:${peer}:${seq}`, { resolve: (v) => { clearTimeout(timer); resolve(v); } });
    });
}

function onData(peer, record) {
    const s = sessions.get(peer);
    if (!s?.established) return log(`data from ${peer} without a session, dropped`);
    if (record.seq <= s.recvSeq) return log(`record #${record.seq} from ${peer} is a replay, dropped`);
    let p;
    try {
        p = JSON.parse(tls.open(s.recvKey, record, `${peer}>${ID}`));
    } catch {
        return log(`record #${record.seq} from ${peer} failed authentication, dropped`);
    }
    s.recvSeq = record.seq;
    if (p.kind === 'chat') {
        log(`chat #${record.seq} from ${peer}: "${p.text}"`);
        inbox.push({ from: peer, kind: 'chat', text: p.text, at: new Date().toISOString() });
        sendSecure(peer, { kind: 'ack', ref: record.seq, sha256: crypto.createHash('sha256').update(p.text).digest('hex') });
    } else if (p.kind === 'file') {
        const data = Buffer.from(p.content, 'base64');
        const sha = crypto.createHash('sha256').update(data).digest('hex');
        fs.mkdirSync(INBOX, { recursive: true });
        fs.writeFileSync(path.join(INBOX, path.basename(p.name)), data);
        log(`file #${record.seq} from ${peer}: ${p.name}, ${data.length} bytes, sha256 ${sha.slice(0, 16)}… saved to ${path.relative(process.cwd(), INBOX)}/`);
        inbox.push({ from: peer, kind: 'file', name: p.name, size: data.length, sha256: sha, at: new Date().toISOString() });
        sendSecure(peer, { kind: 'ack', ref: record.seq, sha256: sha });
    } else if (p.kind === 'ack') {
        waiters.get(`ack:${peer}:${p.ref}`)?.resolve({ sha256: p.sha256 });
        waiters.delete(`ack:${peer}:${p.ref}`);
    }
}

function deliver(m) {
    if (m.type === 'hs') onHandshake(m.src, m.body).catch((e) => fail(m.src, e.message, true));
    else if (m.type === 'data') onData(m.src, m.body);
    else if (m.type === 'alert') {
        log(`alert from ${m.src}: ${m.body.reason}`);
        sessions.delete(m.src);
        waiters.get(`hs:${m.src}`)?.reject(new Error(`${m.src}: ${m.body.reason}`));
    }
    return { via: 'local', packets: 0 };
}

// ---------- broadcast ----------
const seen = new Set();
const certCache = {};

async function certOf(node) {
    if (!certCache[node]) certCache[node] = new crypto.X509Certificate(await (await fetch(`${CA}/cert/node-${node}`)).text());
    return certCache[node];
}

const children = (src) => {
    const parent = bfs(src);
    return alive.filter((n) => parent[n] === ID);
};

function broadcast(text) {
    const id = crypto.randomBytes(4).toString('hex');
    const body = { text, at: new Date().toISOString() };
    const sig = crypto.sign('sha256', Buffer.from(`${ID}|${id}|${JSON.stringify(body)}`), privateKey).toString('base64');
    seen.add(`${ID}:${id}`);
    const to = children(ID);
    for (const n of to) link.send(n, { k: 'bcast', src: ID, id, body, sig });
    log(`broadcast ${id}: "${text}" -> tree children [${to.join(', ')}]`);
    return { id, children: to, tree: bfs(ID) };
}

async function onBroadcast(from, m) {
    const key = `${m.src}:${m.id}`;
    if (seen.has(key)) return log(`broadcast ${m.id} from ${m.src} via ${from}: duplicate, ignored`);
    seen.add(key);
    const cert = await certOf(m.src);
    const ok = crypto.verify('sha256', Buffer.from(`${m.src}|${m.id}|${JSON.stringify(m.body)}`), cert.publicKey, Buffer.from(m.sig, 'base64'));
    if (!ok) return log(`broadcast ${m.id} claiming ${m.src}: BAD signature, dropped`);
    const to = children(m.src).filter((n) => n !== from);
    log(`broadcast ${m.id} from ${m.src} via ${from}: "${m.body.text}", signature OK; forward to [${to.join(', ') || 'none, leaf'}]`);
    inbox.push({ from: m.src, kind: 'broadcast', via: from, text: m.body.text, at: new Date().toISOString() });
    for (const n of to) link.send(n, m);
}

// ---------- control interface ----------
function readBody(req) {
    return new Promise((resolve) => {
        let s = '';
        req.on('data', (d) => { s += d; });
        req.on('end', () => { try { resolve(JSON.parse(s || '{}')); } catch { resolve({}); } });
    });
}

http.createServer(async (req, res) => {
    const reply = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj, null, 2)); };
    try {
        const b = req.method === 'POST' ? await readBody(req) : {};
        const url = new URL(req.url, 'http://node');
        if (url.pathname === '/status') {
            return reply(200, {
                node: ID, cert: CERT, uptime_s: Math.round((Date.now() - t0) / 1000), neighbours: neighbourIds, alive, down_links: [...link.down],
                sessions: [...sessions].map(([p, s]) => ({ peer: p, role: s.role, established: Boolean(s.established), sent: s.sendSeq, received: s.recvSeq })),
                link: { mtu: link.mtu, bitrate: link.bitrate, ...link.stats },
            });
        }
        if (url.pathname === '/routes') {
            return reply(200, { node: ID, routes: Object.fromEntries(Object.keys(topo.nodes).filter((d) => d !== ID).map((d) => [d, nextHop[d] ? { next_hop: nextHop[d], path: pathTo(d).join('>') } : 'unreachable'])) });
        }
        if (url.pathname === '/inbox') return reply(200, inbox);
        if (url.pathname === '/handshake') return reply(200, await handshake(b.to));
        if (url.pathname === '/send') {
            const hs = await handshake(b.to);
            const started = Date.now();
            const s = sendSecure(b.to, { kind: 'chat', text: b.text });
            log(`chat #${s.seq} -> ${b.to}: "${b.text}" (${s.bytes} bytes encrypted, ${s.packets} packets)`);
            const ack = await waitAck(b.to, s.seq);
            const ok = ack.sha256 === crypto.createHash('sha256').update(b.text).digest('hex');
            return reply(200, { to: b.to, seq: s.seq, handshake: hs, ciphertext: `${s.record.ct.slice(0, 32)}…`, packets: s.packets, delivered_ms: Date.now() - started, ack_hash_ok: ok });
        }
        if (url.pathname === '/file') {
            const hs = await handshake(b.to);
            const data = Buffer.from(b.content, 'base64');
            const sha = crypto.createHash('sha256').update(data).digest('hex');
            const started = Date.now();
            const s = sendSecure(b.to, { kind: 'file', name: b.name, content: b.content });
            log(`file ${b.name} (${data.length} bytes, sha256 ${sha.slice(0, 16)}…) -> ${b.to}: ${s.bytes} bytes encrypted, ${s.packets} packets`);
            const ack = await waitAck(b.to, s.seq);
            return reply(200, { to: b.to, name: b.name, size: data.length, sha256: sha, receiver_sha256: ack.sha256, match: ack.sha256 === sha, packets_first_hop: s.packets, delivered_ms: Date.now() - started, handshake: hs });
        }
        if (url.pathname === '/broadcast') return reply(200, broadcast(b.text));
        if (url.pathname === '/link') {
            link.setDown(b.peer, !b.up);
            log(`link ${ID}-${b.peer} set ${b.up ? 'UP' : 'DOWN'} (radio ${b.up ? 'on' : 'off'})`);
            return reply(200, { link: `${ID}-${b.peer}`, up: Boolean(b.up) });
        }
        if (url.pathname === '/reset') {
            sessions.delete(b.peer);
            return reply(200, { reset: b.peer });
        }
        reply(404, { error: 'not found' });
    } catch (e) {
        reply(500, { error: e.message });
    }
}).listen(topo.nodes[ID].control, process.env.CONTROL_HOST || '127.0.0.1');

loadRoot().then(() => log(`up: udp ${topo.nodes[ID].port}, control ${topo.nodes[ID].control}, neighbours [${neighbourIds.join(', ')}], MTU ${link.mtu} bytes, ${link.bitrate} bit/s, cert ${CERT}`));
