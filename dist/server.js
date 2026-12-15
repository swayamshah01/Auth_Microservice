import 'dotenv/config';
import { readFileSync } from 'node:fs';
import { Pool } from 'pg';
import { z } from 'zod';
import { createApp } from './app.js';
import { createTokens } from './services/tokens.js';
import { security } from './services/security.js';
import { mailer } from './services/mail.js';
import { cleanup } from './models/user.js';
const config = z
    .object({
    DATABASE_URL: z.string().min(1),
    JWT_ISSUER: z.string().url(),
    JWT_AUDIENCE: z.string().min(1),
    PORT: z.coerce.number().int().min(1).max(65535),
})
    .parse(process.env);
const db = new Pool({ connectionString: config.DATABASE_URL, connectionTimeoutMillis: 5000 });
db.on('error', (error) => console.error('Database connection error', error.name));
const tokens = await createTokens(readFileSync('keys/private.pem', 'utf8'), config.JWT_ISSUER, config.JWT_AUDIENCE);
if (process.env.NODE_ENV === 'production' && !config.JWT_ISSUER.startsWith('https://')) {
    throw new Error('Production requires an HTTPS JWT issuer');
}
const tx = async (work) => {
    const client = await db.connect();
    try {
        await client.query('BEGIN');
        const result = await work(client);
        await client.query('COMMIT');
        return result;
    }
    catch (error) {
        await client.query('ROLLBACK');
        throw error;
    }
    finally {
        client.release();
    }
};
const app = await createApp(db, tokens, tx, security(readFileSync('keys/security.key'), mailer()));
setInterval(() => void cleanup(db).catch(() => console.error('Auth cleanup failed')), 3600000).unref();
const server = app.listen(config.PORT, '127.0.0.1', () => {
    console.log('Auth service running on http://127.0.0.1:' + config.PORT);
});
for (const signal of ['SIGINT', 'SIGTERM']) {
    process.once(signal, () => server.close(() => void db.end()));
}
