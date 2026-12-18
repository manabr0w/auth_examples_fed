// Lab 5: signature check of Auth0 tokens with the tenant certificate (/pem) and JWE sealing of the token.
const crypto = require('crypto');
const { importX509, jwtVerify, CompactEncrypt, compactDecrypt, decodeProtectedHeader } = require('jose');
const a = require('../common/auth0');

let certKey;

// The tenant publishes its signing certificate at https://<domain>/pem.
async function loadKey(t) {
    const res = await fetch(`https://${t.domain}/pem`);
    if (!res.ok) throw new Error(`GET /pem: HTTP ${res.status}`);
    certKey = await importX509(await res.text(), 'RS256');
    return certKey;
}

async function verify(t, token) {
    const { payload, protectedHeader } = await jwtVerify(token, certKey, {
        issuer: `https://${t.domain}/`,
        audience: t.audience,
        algorithms: ['RS256'],
    });
    return { payload, header: protectedHeader };
}

// A symmetric key that only the server knows; kept in .tokens/ so tokens survive a restart.
function sealKey() {
    let saved = a.load('lab5_jwe_key.json');
    if (!saved) {
        saved = { k: crypto.randomBytes(32).toString('base64url') };
        a.save('lab5_jwe_key.json', saved);
    }
    return Buffer.from(saved.k, 'base64url');
}

// Nested JWT (RFC 7519, 11.2): the signed JWT becomes the plaintext of a JWE.
async function seal(jwt) {
    return new CompactEncrypt(new TextEncoder().encode(jwt))
        .setProtectedHeader({ alg: 'dir', enc: 'A256GCM', cty: 'JWT' })
        .encrypt(sealKey());
}

async function unseal(jwe) {
    const { plaintext } = await compactDecrypt(jwe, sealKey());
    return new TextDecoder().decode(plaintext);
}

const isJwe = (token) => token.split('.').length === 5 && decodeProtectedHeader(token).enc !== undefined;

module.exports = { loadKey, verify, seal, unseal, isJwe };
