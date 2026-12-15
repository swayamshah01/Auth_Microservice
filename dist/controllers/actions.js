import { active, one } from '../models/user.js';
export const denied = { status: 401, body: { error: 'Invalid or expired credentials' } };
export const mfaRequired = {
    status: 401,
    body: { error: 'Authenticator or recovery code required', mfa_required: true },
};
export const ok = { status: 200, body: { ok: true } };
export const result = (body) => ({ status: 200, body });
export function actions(transaction) {
    // Expected failures commit attempt counters and reuse detection. Exceptions roll back.
    function action(schema, run) {
        return async (req, res) => {
            const input = schema.safeParse(req.body ?? {});
            if (!input.success) {
                res
                    .status(400)
                    .json({ error: 'Invalid request', fields: input.error.issues.map((i) => i.path.join('.')) });
                return;
            }
            const response = await transaction((db) => run({ db, agent: req.get('user-agent') ?? '', auth: res.locals.auth }, input.data));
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
    function protectedAction(schema, run) {
        return action(schema, async (ctx, data) => {
            const { db, auth } = ctx;
            const user = await one(db, 'SELECT * FROM users WHERE id=$1 FOR UPDATE', [auth.userId]);
            if (!user || !(await active(db, user.id, auth.sid)))
                return denied;
            return run(ctx, user, data);
        });
    }
    return { action, protectedAction };
}
