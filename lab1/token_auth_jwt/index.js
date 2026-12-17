// token_auth with the opaque session id replaced by a signed JWT (HS256).
const crypto = require('crypto');
const express = require('express');
const path = require('path');
const { SignJWT, jwtVerify } = require('jose');

const port = Number(process.env.PORT || 3000);
const TOKEN_TTL = process.env.TOKEN_TTL || '1h';

// Without JWT_SECRET a random key is used, so tokens stop being valid after a restart.
const secret = process.env.JWT_SECRET
    ? new TextEncoder().encode(process.env.JWT_SECRET)
    : crypto.randomBytes(32);

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const users = [
    { login: 'Login', password: 'Password', username: 'Username' },
    { login: 'Login1', password: 'Password1', username: 'Username1' },
];

// The token itself carries the user, so the server keeps no session store.
app.use(async (req, res, next) => {
    const header = req.get('Authorization') || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : header;
    if (!token) return next();
    try {
        const { payload } = await jwtVerify(token, secret, { issuer: 'token_auth_jwt', algorithms: ['HS256'] });
        req.user = payload;
    } catch (e) {
        console.log('rejected token:', e.code || e.message);
        return res.status(401).json({ error: 'invalid_token', reason: e.code || e.message });
    }
    next();
});

app.get('/', (req, res) => {
    if (req.user) {
        return res.json({
            username: req.user.username,
            login: req.user.sub,
            expires_at: new Date(req.user.exp * 1000).toISOString(),
            logout: `http://localhost:${port}/logout`,
        });
    }
    res.sendFile(path.join(__dirname, 'index.html'));
});

// JWT is stateless: logout only removes it on the client.
app.get('/logout', (req, res) => res.redirect('/'));

app.post('/api/login', async (req, res) => {
    const { login, password } = req.body;
    const user = users.find((u) => u.login === login && u.password === password);
    if (!user) {
        return res.status(401).send();
    }
    const token = await new SignJWT({ username: user.username })
        .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
        .setSubject(user.login)
        .setIssuer('token_auth_jwt')
        .setIssuedAt()
        .setExpirationTime(TOKEN_TTL)
        .sign(secret);
    console.log(`issued JWT for ${user.login}`);
    res.json({ token });
});

app.listen(port, () => {
    console.log(`token_auth_jwt listening on port ${port}`);
});
