// Lab 5 demo: what a client sees in a signed JWT and in its JWE form, and which tokens the server rejects.
const { SignJWT, generateKeyPair, decodeJwt, jwtVerify } = require('jose');
const a = require('../common/auth0');
const jwt = require('./jwt');
const { need } = require('../common/env');

(async () => {
    const t = a.tenant();
    await jwt.loadKey(t);
    const r = await a.passwordGrant(t, need('LAB_USER_EMAIL'), need('LAB_USER_PASSWORD'));
    if (r.status !== 200) throw new Error(`login failed: ${r.status} ${r.body.error}`);
    const token = r.body.access_token;

    a.title('Signed JWT (JWS): 3 parts, payload is only base64url');
    console.log(`parts: ${token.split('.').length}, header: ${Buffer.from(token.split('.')[0], 'base64url')}`);
    console.log('payload readable by anyone:', JSON.stringify(decodeJwt(token)).slice(0, 160) + '…');

    a.title('Signature check with the key from /pem');
    const { payload, header } = await jwt.verify(t, token);
    console.log(`OK: alg ${header.alg}, kid ${header.kid}, iss ${payload.iss}, aud ${[].concat(payload.aud).join(', ')}`);

    a.title('Same token sealed as JWE (dir + A256GCM): 5 parts');
    const jwe = await jwt.seal(token);
    const p = jwe.split('.');
    console.log(`header: ${Buffer.from(p[0], 'base64url')}`);
    console.log(`encrypted_key: "${p[1]}" (empty for dir), iv: ${p[2]}, tag: ${p[4]}`);
    console.log(`ciphertext: ${p[3].slice(0, 60)}… (${p[3].length} chars)`);
    try { decodeJwt(jwe); } catch (e) { console.log(`decodeJwt(jwe) by a client: ${e.code}`); }
    console.log(`server unseals and verifies: ${(await jwt.verify(t, await jwt.unseal(jwe))).payload.sub}`);

    a.title('Tokens the server rejects');
    const [h, b, s] = token.split('.');
    const forged = Buffer.from(JSON.stringify({ ...decodeJwt(token), sub: 'auth0|attacker' })).toString('base64url');
    const own = await generateKeyPair('RS256');
    const cases = {
        'payload changed (sub)': `${h}.${forged}.${s}`,
        'signature removed': `${h}.${b}.`,
        'alg none': `${Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url')}.${b}.`,
        'signed by another key': await new SignJWT(decodeJwt(token)).setProtectedHeader({ alg: 'RS256', kid: header.kid }).sign(own.privateKey),
    };
    for (const [name, bad] of Object.entries(cases)) {
        try {
            await jwt.verify(t, bad);
            console.log(`${name}: ACCEPTED (wrong)`);
        } catch (e) {
            console.log(`${name}: rejected, ${e.code}`);
        }
    }
    const old = await new SignJWT({ ...decodeJwt(token), iat: 1700000000, exp: 1700000300 }).setProtectedHeader({ alg: 'RS256' }).sign(own.privateKey);
    try {
        await jwtVerify(old, own.publicKey, { algorithms: ['RS256'] });
        console.log('expired (valid signature, exp in the past): ACCEPTED (wrong)');
    } catch (e) {
        console.log(`expired (valid signature, exp in the past): rejected, ${e.code}`);
    }
    const tampered = jwe.slice(0, -6) + (jwe.endsWith('A') ? 'BBBBBB' : 'AAAAAA');
    try { await jwt.unseal(tampered); } catch (e) { console.log(`JWE tag changed: rejected, ${e.code}`); }
})();
