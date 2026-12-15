import { randomBytes, randomUUID } from 'node:crypto';
import { active, audit, one, type Database } from '../models/user.js';
import type { Security } from './security.js';
import type { Tokens } from './tokens.js';

export function sessions(tokens: Tokens, security: Security) {
  async function issue(db: Database, id: string, sid: string) {
    const refresh_token = randomBytes(32).toString('base64url');
    await db.query('INSERT INTO refresh_tokens(digest,session_id) VALUES($1,$2)', [
      security.digest('refresh', refresh_token),
      sid,
    ]);
    return { ...(await tokens.issue(id, sid)), refresh_token, session_id: sid };
  }
  async function start(db: Database, id: string, agent: string) {
    const sid = randomUUID();
    await db.query('INSERT INTO auth_sessions(id,user_id,agent) VALUES ($1,$2,$3)', [
      sid,
      id,
      agent.slice(0, 200),
    ]);
    await audit(db, id, 'login');
    return issue(db, id, sid);
  }
  async function refresh(db: Database, token: string) {
    const hash = security.digest('refresh', token);
    const row = await one<{ id: string; sid: string }>(
      db,
      `SELECT u.id,s.id AS sid FROM users u
      JOIN auth_sessions s ON s.user_id=u.id JOIN refresh_tokens r ON s.id=r.session_id
      WHERE r.digest=$1 FOR UPDATE OF u`,
      [hash],
    );
    if (!row || !(await active(db, row.id, row.sid))) return;
    const updated = await one(
      db,
      'UPDATE refresh_tokens SET used=true WHERE digest=$1 AND NOT used RETURNING digest',
      [hash],
    );
    if (!updated) {
      await db.query('UPDATE auth_sessions SET revoked=true WHERE id=$1', [row.sid]);
      await audit(db, row.id, 'refresh_reuse');
      return;
    }
    return issue(db, row.id, row.sid);
  }
  return { start, refresh };
}
