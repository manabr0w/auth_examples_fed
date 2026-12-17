// Certificate authority service: publishes the root certificate and node certificates,
// verifies a presented certificate (signature by the root, validity period, name, revocation).
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');

const PKI = process.env.PKI_DIR || path.join(__dirname, 'pki');
const PORT = Number(process.env.CA_PORT || 4000);
const rootPem = fs.readFileSync(path.join(PKI, 'root.pem'), 'utf8');
const root = new crypto.X509Certificate(rootPem);
const revoked = new Set();
const log = (...a) => console.log(new Date().toISOString().slice(11, 23), '[CA]', ...a);

function check(pem, name) {
    let cert;
    try { cert = new crypto.X509Certificate(pem); } catch { return { valid: false, reason: 'not a certificate' }; }
    const info = { subject: cert.subject.replace(/\n/g, ', '), issuer: cert.issuer.replace(/\n/g, ', '), serial: cert.serialNumber, valid_to: cert.validTo };
    const now = Date.now();
    let reason = null;
    if (!cert.checkIssued(root) || !cert.verify(root.publicKey)) reason = 'not signed by RGR Root CA';
    else if (now < Date.parse(cert.validFrom) || now > Date.parse(cert.validTo)) reason = 'outside validity period';
    else if (name && cert.checkHost(name) !== name) reason = `name mismatch: expected ${name}`;
    else if (revoked.has(cert.serialNumber)) reason = 'revoked';
    return { valid: !reason, reason: reason || undefined, ...info };
}

function body(req) {
    return new Promise((resolve) => {
        let s = '';
        req.on('data', (d) => { s += d; });
        req.on('end', () => { try { resolve(JSON.parse(s || '{}')); } catch { resolve({}); } });
    });
}

http.createServer(async (req, res) => {
    const reply = (code, obj, type = 'application/json') => {
        res.writeHead(code, { 'content-type': type });
        res.end(type === 'application/json' ? JSON.stringify(obj) : obj);
    };
    const url = new URL(req.url, 'http://ca');
    if (req.method === 'GET' && url.pathname === '/root.pem') return reply(200, rootPem, 'application/x-pem-file');
    const certMatch = url.pathname.match(/^\/cert\/(node-[A-Z])$/);
    if (req.method === 'GET' && certMatch) {
        const file = path.join(PKI, `${certMatch[1]}.pem`);
        return fs.existsSync(file) ? reply(200, fs.readFileSync(file, 'utf8'), 'application/x-pem-file') : reply(404, { error: 'unknown node' });
    }
    if (req.method === 'POST' && url.pathname === '/verify') {
        const { pem, name, asker } = await body(req);
        const result = check(pem, name);
        log(`verify for ${asker || '?'}: ${result.subject} -> ${result.valid ? 'VALID' : `INVALID (${result.reason})`}`);
        return reply(200, result);
    }
    if (req.method === 'POST' && (url.pathname === '/revoke' || url.pathname === '/unrevoke')) {
        const { name } = await body(req);
        const serial = new crypto.X509Certificate(fs.readFileSync(path.join(PKI, `${name}.pem`))).serialNumber;
        if (url.pathname === '/revoke') revoked.add(serial); else revoked.delete(serial);
        log(`${url.pathname.slice(1)} ${name} (serial ${serial}); revoked now: [${[...revoked].join(', ')}]`);
        return reply(200, { name, serial, revoked: [...revoked] });
    }
    reply(404, { error: 'not found' });
}).listen(PORT, () => log(`listening on :${PORT}, root ${root.subject.replace(/\n/g, ', ')}, valid to ${root.validTo}`));
