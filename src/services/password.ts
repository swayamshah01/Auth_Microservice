import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';

function derive(password: string, salt: string) {
  return new Promise<Buffer>((resolve, reject) => {
    scrypt(password, salt, 64, { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 ** 2 }, (error, key) =>
      error ? reject(error) : resolve(key),
    );
  });
}

export async function hashPassword(password: string) {
  const salt = randomBytes(16).toString('hex');
  const key = await derive(password, salt);
  return salt + ':' + key.toString('hex');
}

export async function checkPassword(password: string, stored?: string) {
  // Do the same expensive work even when the email is unknown.
  const [salt, hash] = stored?.split(':') ?? ['0'.repeat(32), '0'.repeat(128)];
  const key = await derive(password, salt);
  return timingSafeEqual(key, Buffer.from(hash, 'hex')) && !!stored;
}
