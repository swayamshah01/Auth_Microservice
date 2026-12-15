import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  randomBytes,
  randomInt,
  timingSafeEqual,
} from 'node:crypto';
import { TOTP, Secret } from 'otpauth';
import { one, type Database, type User } from '../models/user.js';

export type SendCode = (email: string, purpose: string, code: string) => Promise<void>;
export function security(key: Buffer, send: SendCode) {
  if (key.length !== 32) throw new Error('Invalid security key');
  const digest = (...values: string[]) =>
    createHmac('sha256', key).update(JSON.stringify(values)).digest('hex');
  const encryptionKey = Buffer.from(digest('totp-encryption'), 'hex');

  function setup(user: User) {
    const totp = new TOTP({
      issuer: 'Auth Service',
      label: user.email,
      secret: new Secret({ size: 20 }),
    });
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', encryptionKey, iv);
    cipher.setAAD(Buffer.from(user.id));
    const data = Buffer.concat([cipher.update(totp.secret.base32), cipher.final()]);
    const encrypted = Buffer.concat([iv, cipher.getAuthTag(), data]).toString('base64');
    return { encrypted, secret: totp.secret.base32, uri: totp.toString() };
  }

  function step(id: string, encrypted: string, code: string) {
    const bytes = Buffer.from(encrypted, 'base64');
    const decipher = createDecipheriv('aes-256-gcm', encryptionKey, bytes.subarray(0, 12));
    decipher.setAAD(Buffer.from(id));
    decipher.setAuthTag(bytes.subarray(12, 28));
    const secret = Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString();
    const timestamp = Date.now();
    const delta = new TOTP({ secret }).validate({ token: code, timestamp, window: 1 });
    return delta === null ? -1 : Math.floor(timestamp / 30000) + delta;
  }

  // Call only while holding the user's row lock.
  async function factor(db: Database, user: User, code?: string) {
    if (!user.mfa_secret) return true;
    if (!code) return false;
    const hash = digest('recovery', user.id, code);
    if (user.recovery.includes(hash)) {
      await db.query('UPDATE users SET recovery=array_remove(recovery,$2) WHERE id=$1', [user.id, hash]);
      return true;
    }
    if (!/^\d{6}$/.test(code)) return false;
    const counter = step(user.id, user.mfa_secret, code);
    if (counter <= Number(user.last_step)) return false;
    await db.query('UPDATE users SET last_step=$2 WHERE id=$1', [user.id, String(counter)]);
    return true;
  }

  async function request(db: Database, email: string, purpose: string) {
    const code = purpose === "reset" ? randomBytes(32).toString("base64url") : randomInt(1000000).toString().padStart(6, '0');
    const hash = purpose === 'reset' ? digest('reset', code) : digest('email', email, purpose, code);
    const row = await one(
      db,
      `INSERT INTO auth_codes(email,purpose,digest) VALUES($1,$2,$3)
      ON CONFLICT(email,purpose) DO UPDATE SET digest=$3,attempts=0,issued_at=now()
      WHERE auth_codes.issued_at <= now()-interval '60 seconds' RETURNING email`,
      [email, purpose, hash],
    );
    if (row) return {
      deliver: () => send(email, purpose, code),
      discard: (client: Database) => client.query(
        'DELETE FROM auth_codes WHERE email=$1 AND purpose=$2 AND digest=$3',
        [email, purpose, hash],
      ),
    };
  }

  async function consume(db: Database, email: string, purpose: string, code: string) {
    const row = await one<{ digest: string }>(
      db,
      `UPDATE auth_codes SET attempts=attempts+1
      WHERE email=$1 AND purpose=$2 AND attempts<5 AND issued_at>now()-interval '5 minutes'
      RETURNING digest`,
      [email, purpose],
    );
    if (
      !row ||
      !timingSafeEqual(Buffer.from(row.digest), Buffer.from(digest('email', email, purpose, code)))
    )
      return false;
    // Retain the timestamp so using a code cannot bypass the resend delay.
    await db.query("UPDATE auth_codes SET attempts=5,digest='' WHERE email=$1 AND purpose=$2", [
      email,
      purpose,
    ]);
    return true;
  }
  return { digest, setup, step, factor, request, consume };
}
export type Security = ReturnType<typeof security>;
