import { Router, type RequestHandler } from 'express';
import { rateLimit } from 'express-rate-limit';
import { authController, email } from '../controllers/auth.js';
import { accountController } from '../controllers/account.js';
import { authenticate } from '../middleware/authenticate.js';
import { one, type Database, type Transaction } from '../models/user.js';
import type { Tokens } from '../services/tokens.js';
import type { Security } from '../services/security.js';

export function authRoutes(db: Database, tx: Transaction, tokens: Tokens, security: Security) {
  const router = Router();
  const c = authController(tx, tokens, security);
  const a = accountController(tx, security);
  const limit = rateLimit({
    windowMs: 60000,
    limit: 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many attempts. Try again later.' },
  });
  const budget =
    (kind: string, max: number): RequestHandler =>
    async (req, res, next) => {
      const identity = res.locals.auth?.userId ?? email.safeParse(req.body?.email).data;
      if (!identity) return next();
      const row = await one<{ hits: number }>(
        db,
        `INSERT INTO auth_limits(bucket,hits,until_at) VALUES($1,1,now()+interval '10 minutes')
      ON CONFLICT(bucket) DO UPDATE SET hits=CASE WHEN auth_limits.until_at<=now() THEN 1 ELSE auth_limits.hits+1 END,
      until_at=CASE WHEN auth_limits.until_at<=now() THEN now()+interval '10 minutes' ELSE auth_limits.until_at END
      RETURNING hits`,
        [security.digest(kind, identity)],
      );
      if (!row || row.hits > max) {
        res.status(429).json({ error: 'Too many attempts. Try later.' });
        return;
      }
      next();
    };
  const attempts = budget('attempts', 15);
  const sensitive = budget('account', 12);
  router.post('/otp/request', limit, budget('mail', 5), c.requestCode);
  router.post('/register', limit, budget('signup', 10), c.register);
  router.post('/login', limit, attempts, c.login);
  router.post('/otp/login', limit, attempts, c.loginCode);
  router.post('/password/reset/check', limit, c.checkReset);
  router.post('/password/reset', limit, attempts, c.reset);
  router.post('/refresh', limit, c.refresh);
  router.use(authenticate(tokens));
  router.get('/me', a.me);
  router.get('/sessions', a.list);
  router.get('/events', a.events);
  router.post('/email/verify', limit, sensitive, a.verify);
  router.post('/password/change', limit, sensitive, a.change);
  router.post('/mfa/setup', limit, sensitive, a.setup);
  router.post('/mfa/enable', limit, sensitive, a.enable);
  router.post('/mfa/disable', limit, sensitive, a.disable);
  router.post('/logout', a.logout);
  router.post('/logout-all', a.logoutAll);
  return router;
}
