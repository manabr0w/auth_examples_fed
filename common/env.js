// Loads .env from ENV_FILE, the repository root or its parent directory.
const fs = require('fs');
const path = require('path');

const candidates = [
    process.env.ENV_FILE,
    path.join(__dirname, '..', '.env'),
    path.join(__dirname, '..', '..', '.env'),
].filter(Boolean);

const found = candidates.find((file) => fs.existsSync(file));
if (found) {
    process.loadEnvFile(found);
}

function need(name) {
    const value = process.env[name];
    if (!value) {
        console.error(`Missing ${name}: fill it in ${found || '.env'} (see .env.example)`);
        process.exit(2);
    }
    return value;
}

module.exports = { need, envFile: found };
