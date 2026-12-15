import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { audit, lockUser, one, revokeAll, type Transaction } from '../models/user.js';
import { checkPassword, hashPassword } from '../services/password.js';
import { sessions } from '../services/sessions.js';
import type { Tokens } from '../services/tokens.js';
import type { Security } from '../services/security.js';
import { actions, denied, ok, mfaRequired, result } from './actions.js';

export const email = z.string().trim().toLowerCase().email().max(254);
export const password = z.string().min(15).max(128);
export const code = z.string().regex(/^\d{6}$/);
export const factor = z.union([code, z.string().regex(/^[a-f0-9]{24}$/)]).optional();

const duplicate = {
  status: 409,
  body: {
    code: 'EMAIL_REGISTERED',
    error: 'This email is already registered. Sign in or reset your password.',
  },
};
const expired = {
  status: 410,
  body: {
    code: 'RESET_LINK_EXPIRED',
    error: 'This password reset link has expired or has already been used.',
  },
};
const token = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
export function authController(transaction: Transaction, tokens: Tokens, security: Security) {
  const session = sessions(tokens, security);
  const { action } = actions(transaction);
  const requestCode = action(
    z.object({ email, purpose: z.enum(['continue', 'register', 'login', 'reset', 'verify']) }),
    async ({ db }, data) => {
      const user = await lockUser(db, data.email);
      const continuing = data.purpose === 'continue';
      if (continuing && user && !user.verified) {
        return { status: 403, body: { error: 'Reset your password to verify this email before signing in.' } };
      }
      const purpose = data.purpose === 'continue' ? (user ? 'login' : 'register') : data.purpose;
      if (purpose === 'register' && user) return duplicate;
      const eligible =
        purpose === 'register'
          ? !user
          : purpose === 'reset'
            ? !!user
            : purpose === 'verify'
              ? user && !user.verified
              : user?.verified;
      const pending = eligible ? await security.request(db, data.email, purpose) : undefined;
      return {
        status: 202,
        body: {
          ...(continuing && { purpose }),
          message:
            data.purpose === 'reset'
              ? 'If eligible, a reset link will arrive shortly.'
              : 'If eligible, a code will arrive shortly.',
        },
        waitForMail: continuing || purpose === 'register',
        afterCommit: pending && (async () => {
          try {
            await pending.deliver();
          } catch (error) {
            await transaction(pending.discard);
            throw error;
          }
        }),
      };
    },
  );

  const register = action(z.object({ email, password, code }), async ({ db }, data) => {
    if (await lockUser(db, data.email)) return duplicate;
    if (!(await security.consume(db, data.email, 'register', data.code))) return denied;
    const user = await one<{ id: string; email: string }>(
      db,
      `INSERT INTO users(id,email,password_hash,verified) VALUES($1,$2,$3,true)
      ON CONFLICT(email) DO NOTHING RETURNING id,email`,
      [randomUUID(), data.email, await hashPassword(data.password)],
    );
    return user ? { status: 201, body: user } : duplicate;
  });

  const login = action(z.object({ email, password, factor }), async ({ db, agent }, data) => {
    const user = await lockUser(db, data.email);
    const valid = await checkPassword(data.password, user?.password_hash);
    if (!user || !valid) {
      if (user) await audit(db, user.id, 'password_failed');
      return denied;
    }
    if (!(await security.factor(db, user, data.factor))) return mfaRequired;
    return result(await session.start(db, user.id, agent));
  });

  const loginCode = action(z.object({ email, code, factor }), async ({ db, agent }, data) => {
    const user = await lockUser(db, data.email);
    if (!user?.verified || !(await security.consume(db, data.email, 'login', data.code))) return denied;
    if (!(await security.factor(db, user, data.factor))) return mfaRequired;
    return result(await session.start(db, user.id, agent));
  });

  const checkReset = action(z.object({ token }), async ({ db }, data) => {
    const row = await one<{ remaining: number }>(
      db,
      `
      SELECT floor(extract(epoch FROM (issued_at+interval '5 minutes'-clock_timestamp()))*1000)::int AS remaining
      FROM auth_codes WHERE purpose='reset' AND digest=$1 AND attempts<5
    `,
      [security.digest('reset', data.token)],
    );
    return row && row.remaining > 0 ? result({ expiresInMs: row.remaining }) : expired;
  });

  const reset = action(z.object({ token, newPassword: password, factor }), async ({ db }, data) => {
    const hash = security.digest('reset', data.token);
    const entry = await one<{ email: string }>(
      db,
      "SELECT email FROM auth_codes WHERE purpose='reset' AND digest=$1",
      [hash],
    );
    if (!entry) return expired;
    const user = await lockUser(db, entry.email);
    const valid = await one(
      db,
      "UPDATE auth_codes SET attempts=attempts+1 WHERE email=$1 AND purpose='reset' AND digest=$2 AND attempts<5 AND issued_at>now()-interval '5 minutes' RETURNING email",
      [entry.email, hash],
    );
    if (!user || !valid) return expired;
    if (!(await security.factor(db, user, data.factor))) return mfaRequired;
    await db.query('UPDATE users SET password_hash=$2,verified=true WHERE id=$1', [
      user.id,
      await hashPassword(data.newPassword),
    ]);
    await revokeAll(db, user.id);
    await audit(db, user.id, 'password_reset');
    return ok;
  });

  const refresh = action(z.object({ refresh_token: z.string().length(43) }), async ({ db }, data) => {
    const pair = await session.refresh(db, data.refresh_token);
    return pair ? result(pair) : denied;
  });
  return { requestCode, register, login, loginCode, checkReset, reset, refresh };
}
