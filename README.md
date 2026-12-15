# JWT auth service

Standalone JSON API for a first-party app. Node.js 24+, TypeScript, Express and PostgreSQL.
Run commands from this directory in PowerShell with Docker Desktop running.

```powershell
npm.cmd ci
npm.cmd run setup
docker compose up -d --wait db
npm.cmd run dev
```

Setup creates .env, keys/private.pem (JWT signing) and keys/security.key (OTP protection and MFA encryption) once.
Back up these files securely. Replacing security.key makes enrolled authenticators unreadable and invalidates refresh tokens.
The database volume keeps its original password, so keep the matching .env across restarts.
The dev command compiles and starts once. Restart it after edits. Stop with Ctrl+C.
Run `docker compose stop db` to pause the database without removing data.

## Try it

Open http://127.0.0.1:4100/ for the JSON endpoint list or http://127.0.0.1:4100/health to check database connectivity.

Auth operations require encrypted JSON envelopes. The names below and on the root page describe the logical operations inside those envelopes. Plaintext Postman requests will return 400. Use npm test for the offline workflow tests or use the encrypted client below. Install the vendored package alongside the other dependencies using npm ci.

1. Send **Request email code for register**. Without SMTP in development, open the latest
   `keys/outbox/*-register.json` file. Copy the six digits, including leading zeros, to `code`.
2. Send **Register**, **Password login**, then **Profile**. Existing accounts can skip registration.
   Older accounts start unverified. Sign in with the password, request a **verify** code, set `code`
   and send **Verify existing email** before passwordless login or MFA setup.
3. For passwordless login request a **login** code, update `code`, then send **Email login**.
4. To enable MFA, send **Start authenticator setup**. Enter the returned Base32 secret into an
   authenticator app (time-based, SHA-1, 6 digits, 30 seconds). Within ten minutes set `factor` to the current
   app code and send **Confirm authenticator**. Store all eight recovery codes in a password manager immediately.
   All sessions end. Wait for the next app code, update `factor` and use **Login with MFA**.
5. Request purpose reset and open the emailed link within five minutes. POST /api/auth/password/reset accepts token, newPassword and optional factor. Set PASSWORD_RESET_URL to the frontend /reset-password page (default http://localhost:5173/reset-password in development, HTTPS required in production).

### Encrypted client example

In a Node ES module loaded from the service directory, use the package to fetch /api/crypto-key and submit a version 3 JWE envelope to /api/secure or /api/secure/<operation>. Request and response carry only a jwe field, with request IDs inside the ciphertext. Install matching versions at both ends. Provide credentials from a trusted source. Use HTTPS outside loopback. Separate the API encryption keys from the JWT signing keys. Each process generates its own ephemeral encryption key. Use a single instance or sticky routing with coordinated keys and replay tracking.

```js
import { encryptedClient } from '@peblo/crypto';
const request = encryptedClient('http://127.0.0.1:4100/api');
const login = await request('/auth/login', {
  method: 'POST',
  body: {email: process.env.DEMO_EMAIL, password: process.env.DEMO_PASSWORD}
});
if (!login.ok) throw new Error('Sign-in failed');
const pair = await login.json();
const profile = await request('/auth/me', {bearer:pair.access_token});
console.log(profile.status);
```

### Security behavior

- Email codes are purpose-bound and expire after five minutes, five attempts or one use. Resends have a 60-second
  cooldown. Signup for an existing address returns 409 EMAIL_REGISTERED. This reveals account membership. Login and reset requests keep generic 202 responses. POST /api/auth/password/reset/check checks the token without consuming it. Expired and used tokens return 410 RESET_LINK_EXPIRED. Email is a sign-in or recovery
  method. The separate optional second factor is TOTP or a single-use recovery code.
- Login issues a 15-minute JWT and a rotating refresh token tied to a seven-day session. Keep refresh tokens
  on the consuming backend. Serialize refresh requests and replace the old token immediately. Reusing any older
  refresh token revokes that session. Login is required again after an ambiguous refresh failure.
- GET sessions lists active sessions. POST logout with an empty object ends the current session or pass
  `session_id` to revoke another one you own. Password changes, resets, MFA changes and logout-all revoke all
  sessions. GET events lists the last 30 recorded account events. Cleanup runs hourly with 90-day event retention.
- Invalid bodies return 400, invalid credentials return 401, and throttling returns 429. Sensitive routes share
  a per-process IP budget of 30/minute. PostgreSQL also enforces account budgets over ten minutes including
  five email requests and 15 login/reset attempts. Successful attempts also count.

## Consuming API

Configure the other backend with the trusted issuer and its own audience (JWT_AUDIENCE).
Example using jose in that backend, with the key set created once at module scope:

```ts
import { createRemoteJWKSet, jwtVerify } from 'jose';

const issuer = 'http://127.0.0.1:4100';
const keys = createRemoteJWKSet(new URL('/.well-known/jwks.json', issuer));

export async function verifyAccess(token: string) {
  const { payload } = await jwtVerify(token, keys, {
    issuer, audience: 'demo-api', algorithms: ['RS256'], typ: 'at+jwt',
    requiredClaims: ['exp', 'iat', 'sub']
  });
  return payload.sub!;
}
```

Reject verification failures with 401. Use the verified subject as the user ID in your own database.
Check resource ownership and permissions separately. Never copy the private key or auth database credentials.
The service checks sessions for its own protected routes. Other APIs verifying JWTs offline may accept an
already-issued token for up to 15 minutes after revocation. One configured audience is supported.
This is a first-party API without OAuth/OIDC or browser SSO.

## Before production

Set NODE_ENV=production, JWT_ISSUER to the public HTTPS issuer and JWT_AUDIENCE to the intended API.
Supply SMTP_HOST, SMTP_PORT (587 with STARTTLS or 465 with implicit TLS), SMTP_USER, SMTP_PASS and SMTP_FROM
from a secret manager. Verify delivery to a controlled mailbox before launch. SMTP is asynchronous with no
durable retry queue. Monitor delivery failures. The local outbox stores plaintext codes and is for development
only. Do not expose the project folder as static files.

Use a same-host TLS proxy to the loopback listener, configure trusted proxy hops for your actual topology
before relying on IP limits, and enforce shared limits at the edge. Mount backed-up keys with restrictive ACLs.
Use a dedicated database account, TLS, backups and a reviewed schema migration process. Startup currently
creates or upgrades tables and requires DDL privileges. Compose uses a local administrator for development.
Plan signing-key rotation, test recovery and load, and review security before exposing a public deployment.

## Layout and testing

Routes connect HTTP endpoints to controllers. Models define storage and shared queries. Controllers return JSON.
Services handle passwords and tokens. Middleware protects authenticated routes.

`npm.cmd test` builds and runs the HTTP suite with isolated in-memory PGlite.
For the Docker database, run the following after building. Test writes are rolled back.

```powershell
$env:TEST_POSTGRES = '1'
node --test test/auth.test.mjs
Remove-Item Env:TEST_POSTGRES
```
