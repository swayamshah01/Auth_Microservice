import { encryptedClient } from '@peblo/crypto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { PGlite } from '@electric-sql/pglite';
import { Client } from 'pg';
import { createLocalJWKSet, jwtVerify, SignJWT } from 'jose';
import { createApp } from '../dist/app.js';
import { createTokens } from '../dist/services/tokens.js';
import { security } from '../dist/services/security.js';
import { TOTP } from 'otpauth';

test('auth HTTP workflow', async (t) => {
  let db;
  if (process.env.TEST_POSTGRES === '1') {
    process.loadEnvFile();
    db = new Client({ connectionString: process.env.DATABASE_URL });
    await db.connect();
    t.after(async () => {
      await db.query('ROLLBACK');
      await db.end();
    });
    await db.query('BEGIN');
  } else {
    db = new PGlite();
    t.after(() => db.close());
  }
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const issuer = 'https://auth.example.test';
  const tokens = await createTokens(
    privateKey.export({ format: 'pem', type: 'pkcs8' }),
    issuer,
    'demo-api',
  );
  const mail = new Map();
  let failOnce = true;
  const sec = security(Buffer.alloc(32, 1), async (email, purpose, code) => {
    if (email === 'retry@example.com' && failOnce) {
      failOnce = false;
      throw Object.assign(new Error('Simulated SMTP failure'), { code: 'ECONNECTION' });
    }
    mail.set(email + purpose, code);
  });
  const tx = db instanceof PGlite ? (work) => db.transaction(work) : (work) => work(db);
  const app = await createApp(db, tokens, tx, sec);
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  let base = 'http://127.0.0.1:' + server.address().port;
  await t.test('root lists API endpoints and health checks the database', async () => {
    const response = await fetch(base + '/');
    assert.equal(response.status, 200);
    const { endpoints } = await response.json();
    assert.equal(endpoints.login, 'POST /api/auth/login');
    assert.equal(endpoints.health, 'GET /health');
    assert.deepEqual(await (await fetch(base + '/health')).json(), { status: 'ok' });
  });
  const account = { email: randomUUID() + '@example.com', password: 'example test password' };
  let request = encryptedClient(base + '/api');
  const post = (path, data, token) =>
    request('/auth/' + path, { method: 'POST', body: data, bearer: token });
  async function otp(purpose, email = account.email) {
    assert.equal((await post('otp/request', { purpose, email })).status, 202);
    return mail.get(email + purpose);
  }
  const me = (token) => request('/auth/me', { bearer: token });
  await t.test('registration reports SMTP failure and allows immediate retry', async () => {
    const email = 'retry@example.com';
    const failed = await post('otp/request', { email, purpose: 'register' });
    assert.equal(failed.status, 503);
    assert.equal((await failed.json()).code, 'OTP_DELIVERY_FAILED');
    assert.match(await otp('register', email), /^\d{6}$/);
  });
  let user, jwt;
  await t.test('registration validates input and returns only public fields', async () => {
    assert.equal((await post('register', { ...account, password: 'short' })).status, 400);
    const code = await otp('register');
    assert.equal((await post('register', account)).status, 400);
    const response = await post('register', { ...account, code });
    assert.equal(response.status, 201);
    user = await response.json();
    assert.deepEqual(user, { id: user.id, email: account.email });
    assert.equal(
      (await post('register', { ...account, code, email: account.email.toUpperCase() })).status,
      409,
    );
    const duplicate = await post('otp/request', {
      email: account.email.toUpperCase(),
      purpose: 'register',
    });
    assert.equal(duplicate.status, 409);
    assert.equal((await duplicate.json()).code, 'EMAIL_REGISTERED');
    const stored = await db.query('SELECT password_hash FROM users WHERE id=$1', [user.id]);
    assert.notEqual(stored.rows[0].password_hash, account.password);
  });
  await t.test('login and protected profile', async () => {
    assert.equal((await post('login', { ...account, password: 'incorrect test password' })).status, 401);
    const response = await post('login', account);
    assert.equal(response.status, 200);
    jwt = (await response.json()).access_token;
    assert.deepEqual(await (await me(jwt)).json(), {
      ...user,
      email_verified: true,
      mfa_enabled: false,
    });
  });
  await t.test('a separate API verifies the signature and audience using JWKS', async () => {
    const keys = await (await fetch(base + '/.well-known/jwks.json')).json();
    assert.equal(keys.keys[0].d, undefined);
    const verify = (audience) =>
      jwtVerify(jwt, createLocalJWKSet(keys), {
        issuer,
        audience,
        algorithms: ['RS256'],
        typ: 'at+jwt',
      });
    assert.equal((await verify('demo-api')).payload.sub, user.id);
    await assert.rejects(verify('unrelated-api'), { code: 'ERR_JWT_CLAIM_VALIDATION_FAILED' });
  });
  await t.test('missing, altered, expired, wrong issuer and wrong audience return 401', async () => {
    assert.equal((await me()).status, 401);
    const parts = jwt.split('.');
    parts[1] = Buffer.from(JSON.stringify({ sub: randomUUID() })).toString('base64url');
    assert.equal((await me(parts.join('.'))).status, 401);
    for (const [iss, aud, exp] of [
      [issuer, issuer, 1],
      ['other', issuer, '5m'],
      [issuer, 'other', '5m'],
    ]) {
      const bad = await new SignJWT({ sid: JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url')).sid })
        .setProtectedHeader({ alg: 'RS256', typ: 'at+jwt' })
        .setSubject(user.id)
        .setIssuedAt()
        .setIssuer(iss)
        .setAudience(aud)
        .setExpirationTime(exp)
        .sign(privateKey);
      assert.equal((await me(bad)).status, 401);
    }
  });
  await t.test('passwordless login, OTP reuse and refresh family revocation', async () => {
    const data = { email: account.email, code: await otp('login') };
    const pair = await (await post('otp/login', data)).json();
    assert.ok(pair.refresh_token);
    assert.equal((await post('otp/login', data)).status, 401);
    const rotated = await (await post('refresh', pair)).json();
    assert.ok(rotated.refresh_token && rotated.refresh_token !== pair.refresh_token);
    assert.equal((await post('refresh', pair)).status, 401);
    assert.equal((await post('refresh', rotated)).status, 401);
    assert.equal((await me(rotated.access_token)).status, 401);
    assert.equal((await me(jwt)).status, 200);
  });
  await t.test('password reset invalidates old sessions and password', async () => {
    const data = {
      token: await otp('reset'),
      newPassword: 'another test password',
    };
    assert.match(data.token, /^[A-Za-z0-9_-]{43}$/);
    assert.equal((await post('password/reset', { ...data, token: '123456' })).status, 400);
    assert.equal((await post('password/reset', { ...data, token: 'x'.repeat(43) })).status, 410);
    const check = () => post('password/reset/check', { token: data.token });
    assert.ok((await (await check()).json()).expiresInMs > 0);
    assert.equal((await check()).status, 200);
    assert.equal((await post('password/reset', data)).status, 200);
    assert.equal((await check()).status, 410);
    assert.equal((await post('password/reset', data)).status, 410);
    assert.equal((await me(jwt)).status, 401);
    assert.equal((await post('login', account)).status, 401);
    account.password = data.newPassword;
    jwt = (await (await post('login', account)).json()).access_token;
    assert.ok(jwt);
  });
  // A second instance gets its own IP limiter but shares the account budgets.
  const secondApp = await createApp(db, tokens, tx, sec);
  const secondServer = secondApp.listen(0, '127.0.0.1');
  await once(secondServer, 'listening');
  t.after(() => secondServer.close());
  base = 'http://127.0.0.1:' + secondServer.address().port;
  request = encryptedClient(base + '/api');
  await t.test('TOTP enrollment, replay rejection, recovery and logout', async () => {
    const setup = await (await post('mfa/setup', account, jwt)).json();
    const appCode = new TOTP({ secret: setup.secret });
    const code = appCode.generate();
    const enabled = await (await post('mfa/enable', { ...account, code }, jwt)).json();
    assert.equal(enabled.recovery_codes.length, 8);
    assert.equal((await me(jwt)).status, 401);
    assert.equal((await post('login', account)).status, 401);
    assert.equal((await post('login', { ...account, factor: code })).status, 401);
    const next = appCode.generate({ timestamp: Date.now() + 30000 });
    const pair = await (await post('login', { ...account, factor: next })).json();
    assert.ok(pair.access_token);
    const recovery = { ...account, factor: enabled.recovery_codes[0] };
    const second = await (await post('login', recovery)).json();
    assert.ok(second.access_token);
    assert.equal((await post('login', recovery)).status, 401);
    for (const route of ['sessions', 'events']) {
      const history = await request('/auth/' + route, { bearer: pair.access_token });
      assert.equal(history.status, 200);
      assert.ok((await history.json()).length >= 2);
    }
    assert.equal(
      (await post('logout', { session_id: second.session_id }, pair.access_token)).status,
      200,
    );
    assert.equal((await me(second.access_token)).status, 401);
    assert.equal((await post('logout-all', {}, pair.access_token)).status, 200);
    assert.equal((await me(pair.access_token)).status, 401);
  });
  await t.test('expired OTP, purpose binding, resend cooldown and attempt cap', async () => {
    const email = randomUUID() + '@example.com';
    const pending = await sec.request(db,email,'reset');
    await pending.deliver();
    const resetToken = mail.get(email+'reset');
    assert.equal((await post('password/reset/check',{token:resetToken})).status,200);
    await db.query(
      "UPDATE auth_codes SET issued_at=now()-interval '6 minutes' WHERE email=$1 AND purpose='reset'",
      [email],
    );
    assert.equal((await post('password/reset/check', { token: resetToken })).status, 410);
    const code = await otp('register', email);
    assert.equal(await otp('register', email), code);
    assert.equal(await sec.consume(db, email, 'login', code), false);
    for (let i = 0; i < 5; i++)
      assert.equal(
        await sec.consume(db, email, 'register', code === '000000' ? '111111' : '000000'),
        false,
      );
    assert.equal(await sec.consume(db, email, 'register', code), false);
    await db.query(
      "UPDATE auth_codes SET attempts=0,issued_at=now()-interval '6 minutes' WHERE email=$1",
      [email],
    );
    assert.equal(await sec.consume(db, email, 'register', code), false);
  });
  await t.test('email budget and generic responses for unknown accounts', async () => {
    const email = randomUUID() + '@example.com';
    for (let i = 0; i < 5; i++) assert.equal(await otp('login', email), undefined);
    assert.equal((await post('otp/request', { purpose: 'login', email })).status, 429);
  });
  await t.test('legacy user can verify email and change password', async () => {
    const { hashPassword } = await import('../dist/services/password.js');
    const email = randomUUID() + '@example.com';
    const password = 'a legacy test credential';
    await db.query('INSERT INTO users(id,email,password_hash) VALUES ($1,$2,$3)', [
      randomUUID(),
      email,
      await hashPassword(password),
    ]);
    const pair = await (await post('login', { email, password })).json();
    assert.equal((await (await me(pair.access_token)).json()).email_verified, false);
    assert.equal(await otp('login', email), undefined);
    const code = await otp('verify', email);
    assert.equal((await post('email/verify', { password, code }, pair.access_token)).status, 200);
    assert.equal((await (await me(pair.access_token)).json()).email_verified, true);
    assert.equal(
      (
        await post(
          'password/change',
          { password, newPassword: 'new account password' },
          pair.access_token,
        )
      ).status,
      200,
    );
    assert.equal((await me(pair.access_token)).status, 401);
  });
  const onboarding = (await createApp(db, tokens, tx, sec)).listen(0, '127.0.0.1');
  await once(onboarding, 'listening');
  t.after(() => onboarding.close());
  request = encryptedClient('http://127.0.0.1:' + onboarding.address().port + '/api');
  await t.test('continue by email registers a new user and then sends login codes', async () => {
    const email = randomUUID() + '@example.com';
    const request = () => post('otp/request', { email, purpose: 'continue' });
    const first = await request();
    assert.equal(first.status, 202);
    assert.equal((await first.json()).purpose, 'register');
    const code = mail.get(email + 'register');
    assert.match(code, /^\d{6}$/);
    assert.equal((await post('otp/login', { email, code })).status, 401);
    assert.equal((await post('register', { ...account, email, code })).status, 201);
    const next = await request();
    assert.equal((await next.json()).purpose, 'login');
    const login = await post('otp/login', { email, code: mail.get(email + 'login') });
    assert.equal(login.status, 200);
  });
});
