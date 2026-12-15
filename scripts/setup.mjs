import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { generateKeyPairSync, randomBytes } from 'node:crypto';

if (!existsSync('.env')) {
  const password = randomBytes(32).toString('hex');
  writeFileSync(
    '.env',
    `POSTGRES_PASSWORD=${password}
DATABASE_URL=postgresql://auth_user:${password}@127.0.0.1:55432/auth_db
PORT=4100
JWT_ISSUER=http://127.0.0.1:4100
JWT_AUDIENCE=peblo-notes
`,
    { flag: 'wx', mode: 0o600 },
  );
}

mkdirSync('keys', { recursive: true });
if (!existsSync('keys/security.key')) {
  writeFileSync('keys/security.key', randomBytes(32), { flag: 'wx', mode: 0o600 });
}
if (!existsSync('keys/private.pem')) {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 3072 });
  writeFileSync('keys/private.pem', privateKey.export({ type: 'pkcs8', format: 'pem' }), {
    flag: 'wx',
    mode: 0o600,
  });
}
