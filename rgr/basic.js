// RGR, basic variant: one client and one server over TCP, every handshake step printed.
// Usage: node rgr/basic.js [--cert]   --cert: the server sends an X.509 certificate checked against the root CA,
//                                    otherwise it generates a key pair and sends the public key (basic variant).
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const path = require('path');
const tls = require('./lib/tls');

const USE_CERT = process.argv.includes('--cert');
const ROGUE = process.argv.includes('--rogue');
const PKI = path.join(__dirname, 'pki');
const PORT = 9443;
const hex = (b, n = 16) => `${b.toString('hex').slice(0, n * 2)}…`;
const say = (who, text) => console.log(`${who === 'C' ? '[client]' : '[server]'} ${text}`);

// Messages are length-prefixed JSON over one TCP connection.
function channel(socket, onMessage) {
    let buf = Buffer.alloc(0);
    socket.on('data', (d) => {
        buf = Buffer.concat([buf, d]);
        while (buf.length >= 4 && buf.length >= 4 + buf.readUInt32BE(0)) {
            const len = buf.readUInt32BE(0);
            onMessage(JSON.parse(buf.subarray(4, 4 + len)));
            buf = buf.subarray(4 + len);
        }
    });
    return (msg) => {
        const body = Buffer.from(JSON.stringify(msg));
        const head = Buffer.alloc(4);
        head.writeUInt32BE(body.length);
        socket.write(Buffer.concat([head, body]));
    };
}

function server() {
    let privateKey;
    let publicPem;
    let certPem;
    if (USE_CERT) {
        const name = ROGUE ? 'rogue' : 'node-B';
        privateKey = crypto.createPrivateKey(fs.readFileSync(path.join(PKI, `${name}.key`)));
        certPem = fs.readFileSync(path.join(PKI, `${name}.pem`), 'utf8');
    } else {
        const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
        privateKey = pair.privateKey;
        publicPem = pair.publicKey.export({ type: 'spki', format: 'pem' });
        say('S', `generated RSA-2048 key pair, public key fingerprint ${tls.fingerprint(Buffer.from(publicPem))}`);
    }
    const srv = net.createServer((sock) => {
        const st = { transcript: [] };
        const send = channel(sock, (m) => {
            if (m.type === 'client_hello') {
                st.clientRandom = Buffer.from(m.random, 'hex');
                st.serverRandom = tls.random();
                st.transcript.push(JSON.stringify(m));
                say('S', `2. got client hello, client random ${hex(st.clientRandom)}`);
                const reply = { type: 'server_hello', random: st.serverRandom.toString('hex'), ...(USE_CERT ? { certificate: certPem } : { public_key: publicPem }) };
                st.transcript.push(JSON.stringify(reply));
                say('S', `2. server hello: server random ${hex(st.serverRandom)} + ${USE_CERT ? 'X.509 certificate' : 'public key'}`);
                send(reply);
            } else if (m.type === 'key_exchange') {
                st.transcript.push(JSON.stringify(m));
                const premaster = tls.decryptPremaster(privateKey, Buffer.from(m.encrypted_premaster, 'base64'));
                say('S', `4. decrypted premaster with the private key: ${hex(premaster)} (${premaster.length} bytes)`);
                st.keys = tls.deriveKeys(premaster, st.clientRandom, st.serverRandom);
                say('S', `5. session keys: client_write ${hex(st.keys.clientKey, 8)}, server_write ${hex(st.keys.serverKey, 8)}`);
            } else if (m.type === 'finished') {
                const plain = JSON.parse(tls.open(st.keys.clientKey, m.record, 'finished'));
                const expected = tls.verifyData(st.keys.master, 'client finished', st.transcript.join('')).toString('hex');
                if (plain.verify_data !== expected) throw new Error('client finished does not match the transcript');
                say('S', `6. client "${plain.text}" decrypted, verify_data matches the transcript`);
                const mine = tls.verifyData(st.keys.master, 'server finished', st.transcript.join('')).toString('hex');
                send({ type: 'finished', record: tls.seal(st.keys.serverKey, 0, 'finished', JSON.stringify({ text: 'ready', verify_data: mine })) });
                say('S', '6. sent "ready" encrypted with server_write key');
            } else if (m.type === 'data') {
                const text = tls.open(st.keys.clientKey, m.record, 'data').toString();
                say('S', `7. secure message #${m.record.seq}: "${text}"`);
                send({ type: 'data', record: tls.seal(st.keys.serverKey, m.record.seq, 'data', Buffer.from(`echo: ${text}`)) });
            }
        });
    });
    return new Promise((r) => srv.listen(PORT, '127.0.0.1', () => r(srv)));
}

async function client() {
    const root = new crypto.X509Certificate(fs.readFileSync(path.join(PKI, 'root.pem')));
    const sock = net.connect(PORT, '127.0.0.1');
    const st = { transcript: [], seq: 0 };
    return new Promise((resolve, reject) => {
        const send = channel(sock, (m) => {
            try {
                if (m.type === 'server_hello') {
                    st.transcript.push(JSON.stringify(m));
                    st.serverRandom = Buffer.from(m.random, 'hex');
                    say('C', `2. got server hello, server random ${hex(st.serverRandom)}`);
                    let publicKey;
                    if (m.certificate) {
                        const cert = new crypto.X509Certificate(m.certificate);
                        say('C', `3. certificate: ${cert.subject.replace(/\n/g, ', ')}; issuer ${cert.issuer.replace(/\n/g, ', ')}; valid to ${cert.validTo}`);
                        const ok = cert.checkIssued(root) && cert.verify(root.publicKey);
                        const inTime = Date.now() < Date.parse(cert.validTo) && Date.now() > Date.parse(cert.validFrom);
                        if (!ok || !inTime || cert.checkHost('node-B') !== 'node-B') {
                            say('C', `3. certificate REJECTED: ${!ok ? 'not signed by RGR Root CA' : !inTime ? 'expired' : 'name mismatch'}`);
                            sock.destroy();
                            return resolve(false);
                        }
                        say('C', '3. certificate signed by RGR Root CA, in validity period, name node-B matches');
                        publicKey = cert.publicKey;
                    } else {
                        say('C', '3. basic variant: no certificate, authentication skipped');
                        publicKey = crypto.createPublicKey(m.public_key);
                    }
                    const premaster = tls.newPremaster();
                    const encrypted = tls.encryptPremaster(publicKey, premaster);
                    say('C', `4. premaster ${hex(premaster)} encrypted with server public key (RSA-OAEP) -> ${encrypted.length} bytes`);
                    const kx = { type: 'key_exchange', encrypted_premaster: encrypted.toString('base64') };
                    st.transcript.push(JSON.stringify(kx));
                    send(kx);
                    st.keys = tls.deriveKeys(premaster, st.clientRandom, st.serverRandom);
                    say('C', `5. session keys: client_write ${hex(st.keys.clientKey, 8)}, server_write ${hex(st.keys.serverKey, 8)}`);
                    const vd = tls.verifyData(st.keys.master, 'client finished', st.transcript.join('')).toString('hex');
                    send({ type: 'finished', record: tls.seal(st.keys.clientKey, 0, 'finished', JSON.stringify({ text: 'ready', verify_data: vd })) });
                    say('C', '6. sent "ready" encrypted with client_write key');
                } else if (m.type === 'finished') {
                    const plain = JSON.parse(tls.open(st.keys.serverKey, m.record, 'finished'));
                    const expected = tls.verifyData(st.keys.master, 'server finished', st.transcript.join('')).toString('hex');
                    if (plain.verify_data !== expected) throw new Error('server finished does not match');
                    say('C', `6. server "${plain.text}" decrypted, verify_data matches -> 7. handshake complete`);
                    for (const text of ['Hello over the secure channel', 'Second message']) {
                        st.seq += 1;
                        const record = tls.seal(st.keys.clientKey, st.seq, 'data', Buffer.from(text));
                        say('C', `7. send #${st.seq}: ciphertext ${record.ct.slice(0, 24)}… tag ${record.tag.slice(0, 12)}…`);
                        send({ type: 'data', record });
                    }
                } else if (m.type === 'data') {
                    say('C', `7. reply #${m.record.seq}: "${tls.open(st.keys.serverKey, m.record, 'data')}"`);
                    if (m.record.seq === 2) { sock.end(); resolve(true); }
                }
            } catch (e) { reject(e); }
        });
        sock.on('connect', () => {
            st.clientRandom = tls.random();
            const hello = { type: 'client_hello', random: st.clientRandom.toString('hex') };
            st.transcript.push(JSON.stringify(hello));
            say('C', `1. client hello, client random ${hex(st.clientRandom)}`);
            send(hello);
        });
    });
}

(async () => {
    console.log(`Mode: ${USE_CERT ? `X.509 certificate${ROGUE ? ' (rogue, self-signed)' : ''}` : 'basic, server key pair'}`);
    const srv = await server();
    const ok = await client();
    srv.close();
    console.log(ok ? 'Result: secure channel established' : 'Result: handshake aborted by the client');
    process.exitCode = ok ? 0 : 1;
})();
