// Handshake primitives modelled on TLS 1.2 with RSA key exchange.
const crypto = require('crypto');

const random = () => crypto.randomBytes(32);

// Step 4: the client encrypts the premaster secret with the server's public key.
const PREMASTER_LEN = 48;
const newPremaster = () => crypto.randomBytes(PREMASTER_LEN);

function encryptPremaster(publicKey, premaster) {
    return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, premaster);
}

function decryptPremaster(privateKey, encrypted) {
    return crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, encrypted);
}

// Step 5: both sides derive the same keys from client random, server random and premaster.
function deriveKeys(premaster, clientRandom, serverRandom) {
    const master = Buffer.from(crypto.hkdfSync('sha256', premaster, Buffer.concat([clientRandom, serverRandom]), 'master secret', 48));
    const block = Buffer.from(crypto.hkdfSync('sha256', master, Buffer.concat([serverRandom, clientRandom]), 'key expansion', 64));
    return { master, clientKey: block.subarray(0, 32), serverKey: block.subarray(32, 64) };
}

// Finished check value: binds the "ready" message to everything said during the handshake.
function verifyData(master, label, transcript) {
    return crypto.createHmac('sha256', master).update(label).update(crypto.createHash('sha256').update(transcript).digest()).digest();
}

// Step 6-7: records are encrypted with AES-256-GCM; seq and both ends go into the authenticated data.
function seal(key, seq, aad, plaintext) {
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv);
    c.setAAD(Buffer.from(`${seq}|${aad}`));
    const ct = Buffer.concat([c.update(plaintext), c.final()]);
    return { seq, iv: iv.toString('base64'), ct: ct.toString('base64'), tag: c.getAuthTag().toString('base64') };
}

function open(key, record, aad) {
    const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(record.iv, 'base64'));
    d.setAAD(Buffer.from(`${record.seq}|${aad}`));
    d.setAuthTag(Buffer.from(record.tag, 'base64'));
    return Buffer.concat([d.update(Buffer.from(record.ct, 'base64')), d.final()]);
}

const fingerprint = (buf) => crypto.createHash('sha256').update(buf).digest('hex').slice(0, 16);

module.exports = { random, newPremaster, encryptPremaster, decryptPremaster, deriveKeys, verifyData, seal, open, fingerprint, PREMASTER_LEN };
