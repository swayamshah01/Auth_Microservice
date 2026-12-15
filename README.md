# Auth service

A standalone authentication API for first-party applications, built with Node.js, TypeScript, Express, and PostgreSQL. It supports password and email-code sign-in, password reset, email verification, optional authenticator MFA, session management, and RS256 access tokens.

## Requirements

- Node.js 24 or newer and npm
- A running PostgreSQL server
- A client using the included `@peblo/crypto` encrypted API protocol

Run commands from `auth-service/`.

## Local setup

```powershell
npm ci
npm run setup
```

`setup` creates `.env`, `keys/private.pem` for JWT signing, and `keys/security.key` for code hashing and MFA encryption. It does not overwrite existing files. The generated database URL expects PostgreSQL at `127.0.0.1:55432`, database `auth_db`, user `auth_user`, and the generated password in `.env`. Create that database and user, or edit `DATABASE_URL` to use your PostgreSQL instance. This repository has no Docker Compose file.

```powershell
npm run dev
```

`dev` builds and starts once; restart after source changes. `npm run build` compiles TypeScript and `npm start` runs the compiled service. The server listens on `127.0.0.1:4100` by default and creates or updates database tables at startup.

Check `http://127.0.0.1:4100/health` for database connectivity. `GET /` lists routes, and `GET /.well-known/jwks.json` serves the public JWT signing key.

## Configuration

| Variable | Purpose | Local default from `setup` |
| --- | --- | --- |
| `DATABASE_URL` | PostgreSQL connection string | `postgresql://auth_user:<generated password>@127.0.0.1:55432/auth_db` |
| `PORT` | Loopback HTTP port | `4100` |
| `JWT_ISSUER` | Issuer in access tokens | `http://127.0.0.1:4100` |
| `JWT_AUDIENCE` | Consuming API audience | `peblo-notes` |
| `PASSWORD_RESET_URL` | Frontend reset page | `http://localhost:5173/reset-password` in development |
| `NODE_ENV` | Set to `production` for deployment | Unset |
| `SMTP_HOST`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | SMTP delivery settings | Unset |
| `SMTP_PORT` | SMTP port | `587` |

Without SMTP in development or test, messages are written to `keys/outbox/`. Registration, verification, and login messages contain a six-digit `code`; reset messages contain a `link`. In production, set SMTP variables, an HTTPS `PASSWORD_RESET_URL`, and an HTTPS `JWT_ISSUER`.

Keep `.env`, `keys/private.pem`, and `keys/security.key` private and backed up. Changing the security key makes stored MFA secrets unreadable and invalidates refresh tokens. Changing the signing key invalidates existing access tokens.

## API protocol

All `/api/auth/*` operations use encrypted `@peblo/crypto` request and response envelopes. Ordinary JSON requests to these routes are rejected. The bodies below describe the **logical JSON inside the encrypted envelope**. `npm ci` installs the vendored package from `vendor/peblo-crypto-3.0.0.tgz`.

```js
import { encryptedClient } from '@peblo/crypto';

const request = encryptedClient('http://127.0.0.1:4100/api');
const response = await request('/auth/login', {
  method: 'POST',
  body: { email: 'you@example.com', password: 'your-long-password' },
});
if (!response.ok) throw new Error(`Login failed: ${response.status}`);
const { access_token, refresh_token } = await response.json();

const profile = await request('/auth/me', { bearer: access_token });
console.log(await profile.json());
```

Use HTTPS over a network. Passwords must be 15–128 characters. Email codes are six digits. An MFA `factor` can be an authenticator code or a recovery code.

### Public operations

| Method and path | Logical request body | Result |
| --- | --- | --- |
| `POST /api/auth/otp/request` | `email`, `purpose` of `continue`, `register`, `verify`, `login`, or `reset` | `continue` returns the selected `register` or `login` purpose and waits for SMTP when sending. Explicit registration returns `409` for an existing email. |
| `POST /api/auth/register` | `email`, `password`, `code` | `201` with user `id` and `email` |
| `POST /api/auth/login` | `email`, `password`, optional `factor` | Access token, refresh token, session ID |
| `POST /api/auth/otp/login` | `email`, `code`, optional `factor` | Same token response; verified email required |
| `POST /api/auth/password/reset/check` | `token` | Remaining lifetime in `expiresInMs` |
| `POST /api/auth/password/reset` | `token`, `newPassword`, optional `factor` | Resets password and revokes all sessions |
| `POST /api/auth/refresh` | `refresh_token` | Rotated access and refresh tokens |

### Bearer-token operations

Pass the access token using the client's `bearer` option.

| Method and path | Logical request body | Result |
| --- | --- | --- |
| `GET /api/auth/me` | None | User ID, email, verification and MFA status |
| `GET /api/auth/sessions` | None | Active sessions |
| `GET /api/auth/events` | None | Up to 30 recent account events |
| `POST /api/auth/email/verify` | `code`, `password` | Verifies an older, unverified account |
| `POST /api/auth/password/change` | `password`, `newPassword`, optional `factor` | Changes password and revokes all sessions |
| `POST /api/auth/mfa/setup` | `password` | Authenticator `secret` and `uri`; expires in 10 minutes |
| `POST /api/auth/mfa/enable` | `code`, `password` | Enables MFA, revokes sessions, returns eight recovery codes |
| `POST /api/auth/mfa/disable` | `password`, `factor` | Disables MFA and revokes sessions |
| `POST /api/auth/logout` | Empty object or `session_id` | Revokes current or specified owned session |
| `POST /api/auth/logout-all` | Empty object | Revokes every session |

For MFA setup, add the returned secret or URI to a TOTP app (SHA-1, six digits, 30-second period), then enable it with a fresh code. Save the recovery codes when returned; each is single-use. Enabling MFA ends existing sessions, so sign in again with a `factor`.

Codes and reset links expire after five minutes and permit at most five attempts. Code requests have a 60-second resend cooldown. Sign-in returns a 15-minute access token and a rotating refresh token for a seven-day session. Replace the stored refresh token after every refresh; reuse of an older token revokes its session. Common failures include `400` for invalid input, `401` for credentials or missing MFA, `410 RESET_LINK_EXPIRED` for an expired reset link, and `429` for rate limits.

## Verifying tokens in another API

Consuming services can verify access tokens with the public JWKS and the configured issuer and audience:

```ts
import { createRemoteJWKSet, jwtVerify } from 'jose';

const issuer = 'http://127.0.0.1:4100';
const keys = createRemoteJWKSet(new URL('/.well-known/jwks.json', issuer));

export async function verifyAccess(token: string) {
  const { payload } = await jwtVerify(token, keys, {
    issuer,
    audience: 'peblo-notes',
    algorithms: ['RS256'],
    typ: 'at+jwt',
    requiredClaims: ['exp', 'iat', 'sub'],
  });
  return payload.sub;
}
```

Use the verified `sub` as the user ID and enforce resource permissions in the consuming API. Offline verification does not check session revocation, so a revoked access token may remain valid until its 15-minute expiry.

## Tests and deployment

```powershell
npm test
```

Tests build the service and run its HTTP suite with an isolated in-memory PGlite database. For production, put a TLS proxy in front of the loopback listener, use a dedicated PostgreSQL account and backups, securely mount the key files, configure SMTP and an HTTPS reset page, and enforce shared rate limits at the edge. Startup currently requires DDL privileges for schema updates. The built-in IP rate limit is per process, and SMTP delivery has no durable retry queue.
