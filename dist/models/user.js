export async function one(db, sql, params = []) {
    return (await db.query(sql, params)).rows[0];
}
export async function initialize(db) {
    const statements = [
        `CREATE TABLE IF NOT EXISTS users (
      id uuid PRIMARY KEY, email text UNIQUE NOT NULL, password_hash text NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now())`,
        `ALTER TABLE users ADD COLUMN IF NOT EXISTS verified boolean NOT NULL DEFAULT false,
      ADD COLUMN IF NOT EXISTS mfa_secret text,
      ADD COLUMN IF NOT EXISTS pending_secret text,
      ADD COLUMN IF NOT EXISTS pending_until timestamptz,
      ADD COLUMN IF NOT EXISTS last_step bigint NOT NULL DEFAULT -1,
      ADD COLUMN IF NOT EXISTS recovery text[] NOT NULL DEFAULT '{}'`,
        `CREATE TABLE IF NOT EXISTS auth_codes (
      email text, purpose text, digest text NOT NULL, attempts int NOT NULL DEFAULT 0,
      issued_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(email,purpose))`,
        "CREATE INDEX IF NOT EXISTS reset_digest_index ON auth_codes(digest) WHERE purpose='reset'",
        `CREATE TABLE IF NOT EXISTS auth_sessions (
      id uuid PRIMARY KEY, user_id uuid REFERENCES users ON DELETE CASCADE NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL DEFAULT now()+interval '7 days',
      revoked boolean NOT NULL DEFAULT false, agent text NOT NULL)`,
        'CREATE INDEX IF NOT EXISTS sessions_user ON auth_sessions(user_id)',
        `CREATE TABLE IF NOT EXISTS refresh_tokens (
      digest text PRIMARY KEY, session_id uuid NOT NULL REFERENCES auth_sessions ON DELETE CASCADE,
      used boolean NOT NULL DEFAULT false)`,
        'CREATE INDEX IF NOT EXISTS refresh_session ON refresh_tokens(session_id)',
        `CREATE TABLE IF NOT EXISTS auth_limits (
      bucket text PRIMARY KEY, hits int NOT NULL, until_at timestamptz NOT NULL)`,
        `CREATE TABLE IF NOT EXISTS auth_events (
      user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE, event text NOT NULL,
      created_at timestamptz NOT NULL DEFAULT clock_timestamp())`,
        'CREATE INDEX IF NOT EXISTS events_user ON auth_events(user_id,created_at)',
    ];
    for (const sql of statements)
        await db.query(sql);
}
export function lockUser(db, email) {
    return one(db, 'SELECT * FROM users WHERE email=$1 FOR UPDATE', [email]);
}
export async function active(db, id, sid) {
    return !!(await one(db, 'SELECT 1 FROM auth_sessions WHERE user_id=$1 AND id=$2 AND NOT revoked AND expires_at>now()', [id, sid]));
}
export async function audit(db, id, event) {
    await db.query('INSERT INTO auth_events(user_id,event) VALUES ($1,$2)', [id, event]);
}
export async function revokeAll(db, id) {
    await db.query('UPDATE auth_sessions SET revoked=true WHERE user_id=$1 AND NOT revoked', [id]);
    await db.query('DELETE FROM auth_codes WHERE email=(SELECT email FROM users WHERE id=$1)', [id]);
    await db.query('UPDATE users SET pending_secret=NULL,pending_until=NULL WHERE id=$1', [id]);
}
export async function cleanup(db) {
    await db.query("DELETE FROM auth_codes WHERE issued_at < now()-interval '10 minutes'");
    await db.query('DELETE FROM auth_sessions WHERE expires_at <= now()');
    await db.query('DELETE FROM auth_limits WHERE until_at <= now()');
    await db.query("DELETE FROM auth_events WHERE created_at < now()-interval '90 days'");
}
