import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { audit, one, revokeAll, type Transaction } from '../models/user.js';
import { checkPassword, hashPassword } from '../services/password.js';
import type { Security } from '../services/security.js';
import { actions, denied, ok, mfaRequired, result } from './actions.js';
import { password, code, factor } from './auth.js';

export function accountController(transaction: Transaction, security: Security) {
  const { protectedAction } = actions(transaction);
  const verify = protectedAction(z.object({ code, password }), async ({ db }, user, data) => {
    if (
      user.verified ||
      !(await checkPassword(data.password, user.password_hash)) ||
      !(await security.consume(db, user.email, 'verify', data.code))
    )
      return denied;
    await db.query('UPDATE users SET verified=true WHERE id=$1', [user.id]);
    await audit(db, user.id, 'email_verified');
    return ok;
  });

  const change = protectedAction(
    z.object({ password, newPassword: password, factor }),
    async ({ db }, user, data) => {
      if (!(await checkPassword(data.password, user.password_hash))) return denied;
      if (!(await security.factor(db, user, data.factor))) return mfaRequired;
      await db.query('UPDATE users SET password_hash=$2 WHERE id=$1', [
        user.id,
        await hashPassword(data.newPassword),
      ]);
      await revokeAll(db, user.id);
      await audit(db, user.id, 'password_changed');
      return ok;
    },
  );

  const setup = protectedAction(z.object({ password }), async ({ db }, user, data) => {
    if (!user.verified || user.mfa_secret || !(await checkPassword(data.password, user.password_hash)))
      return denied;
    const { secret, uri, encrypted } = security.setup(user);
    await db.query(
      "UPDATE users SET pending_secret=$2,pending_until=now()+interval '10 minutes' WHERE id=$1",
      [user.id, encrypted],
    );
    return result({ secret, uri });
  });

  const enable = protectedAction(z.object({ code, password }), async ({ db }, user, data) => {
    const pending = await one<{ pending_secret: string }>(
      db,
      'SELECT pending_secret FROM users WHERE id=$1 AND pending_until>now()',
      [user.id],
    );
    if (!pending || user.mfa_secret || !(await checkPassword(data.password, user.password_hash)))
      return denied;
    const step = security.step(user.id, pending.pending_secret, data.code);
    if (step < 0) return denied;
    const recovery_codes = Array.from({ length: 8 }, () => randomBytes(12).toString('hex'));
    const hashes = recovery_codes.map((c) => security.digest('recovery', user.id, c));
    await db.query('UPDATE users SET mfa_secret=pending_secret,last_step=$2,recovery=$3 WHERE id=$1', [
      user.id,
      String(step),
      '{' + hashes.join(',') + '}',
    ]);
    await revokeAll(db, user.id);
    await audit(db, user.id, 'mfa_enabled');
    return result({ recovery_codes });
  });

  const disable = protectedAction(z.object({ password, factor }), async ({ db }, user, data) => {
    if (
      !user.mfa_secret ||
      !(await checkPassword(data.password, user.password_hash)) ||
      !(await security.factor(db, user, data.factor))
    )
      return denied;
    await db.query("UPDATE users SET mfa_secret=NULL,last_step=-1,recovery='{}' WHERE id=$1", [user.id]);
    await revokeAll(db, user.id);
    await audit(db, user.id, 'mfa_disabled');
    return ok;
  });

  const empty = z.object({});
  const me = protectedAction(empty, async (_, user) =>
    result({
      id: user.id,
      email: user.email,
      email_verified: user.verified,
      mfa_enabled: !!user.mfa_secret,
    }),
  );
  const list = protectedAction(empty, async ({ db, auth }, user) =>
    result(
      (
        await db.query(
          'SELECT id,agent,created_at,expires_at,id=$2 AS current FROM auth_sessions WHERE user_id=$1 AND NOT revoked AND expires_at>now() ORDER BY created_at DESC',
          [user.id, auth.sid],
        )
      ).rows,
    ),
  );
  const events = protectedAction(empty, async ({ db }, user) =>
    result(
      (
        await db.query(
          'SELECT event,created_at FROM auth_events WHERE user_id=$1 ORDER BY created_at DESC LIMIT 30',
          [user.id],
        )
      ).rows,
    ),
  );
  const logout = protectedAction(
    z.object({ session_id: z.string().uuid().optional() }),
    async ({ db, auth }, user, data) => {
      await db.query('UPDATE auth_sessions SET revoked=true WHERE id=$1 AND user_id=$2', [
        data.session_id ?? auth.sid,
        user.id,
      ]);
      await audit(db, user.id, 'logout');
      return ok;
    },
  );
  const logoutAll = protectedAction(empty, async ({ db }, user) => {
    await revokeAll(db, user.id);
    await audit(db, user.id, 'logout_all');
    return ok;
  });
  return { verify, change, setup, enable, disable, me, list, events, logout, logoutAll };
}
