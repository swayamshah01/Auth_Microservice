import type { RequestHandler } from 'express';
import type { z } from 'zod';
import { active, one, type Database, type Transaction, type User } from '../models/user.js';
export const denied = { status: 401, body: { error: 'Invalid or expired credentials' } };
export const mfaRequired = {
  status: 401,
  body: { error: 'Authenticator or recovery code required', mfa_required: true },
};
export const ok = { status: 200, body: { ok: true } };
export const result = (body: object) => ({ status: 200, body });
type Result = { status: number; body: object; waitForMail?: boolean; afterCommit?: () => Promise<void> };
type Context = { db: Database; agent: string; auth: { userId: string; sid: string } };

export function actions(transaction: Transaction) {
  // Expected failures commit attempt counters and reuse detection. Exceptions roll back.
  function action<T>(
    schema: z.ZodType<T>,
    run: (ctx: Context, data: T) => Promise<Result>,
  ): RequestHandler {
    return async (req, res) => {
      const input = schema.safeParse(req.body ?? {});
      if (!input.success) {
        res
          .status(400)
          .json({ error: 'Invalid request', fields: input.error.issues.map((i) => i.path.join('.')) });
        return;
      }
      const response = await transaction((db) =>
        run({ db, agent: req.get('user-agent') ?? '', auth: res.locals.auth }, input.data),
      );
      if (response.afterCommit) {
        const delivery = response.afterCommit().then(() => true, (err) => {
          console.error('OTP delivery failed', err?.code, err?.responseCode);
          return false;
        });
        // Keep login and recovery responses independent of account existence.
        if (response.waitForMail && !(await delivery)) {
          res.status(503).json({ code: 'OTP_DELIVERY_FAILED', error: 'Could not send registration email.' });
          return;
        }
      }
      res.status(response.status).json(response.body);
    };
  }
  function protectedAction<T>(
    schema: z.ZodType<T>,
    run: (ctx: Context, user: User, data: T) => Promise<Result>,
  ) {
    return action(schema, async (ctx, data) => {
      const { db, auth } = ctx;
      const user = await one<User>(db, 'SELECT * FROM users WHERE id=$1 FOR UPDATE', [auth.userId]);
      if (!user || !(await active(db, user.id, auth.sid))) return denied;
      return run(ctx, user, data);
    });
  }
  return { action, protectedAction };
}
