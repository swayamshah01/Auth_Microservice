import { writeFile, mkdir, readdir, stat, unlink } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import nodemailer from 'nodemailer';
import { z } from 'zod';
export function mailer() {
    const configured = process.env.PASSWORD_RESET_URL ||
        (process.env.NODE_ENV !== 'production' ? 'http://localhost:5173/reset-password' : '');
    if (!configured)
        throw new Error('Set PASSWORD_RESET_URL to the Peblo reset page');
    const page = new URL(configured);
    const local = process.env.NODE_ENV !== 'production' && ['localhost', '127.0.0.1'].includes(page.hostname);
    if (page.protocol !== 'https:' && !(local && page.protocol === 'http:')) {
        throw new Error('PASSWORD_RESET_URL must use HTTPS outside local development');
    }
    const link = (token) => page.origin + page.pathname + '#token=' + token;
    if (['development', 'test'].includes(process.env.NODE_ENV ?? 'development') &&
        !process.env.SMTP_HOST) {
        console.log('Development mail only: messages saved under keys/outbox/');
        async function clearExpired() {
            await mkdir('keys/outbox', { recursive: true, mode: 0o700 });
            for (const name of await readdir('keys/outbox')) {
                if (!/^[a-f0-9]{16}-(register|verify|login|reset)\.json$/.test(name))
                    continue;
                const path = 'keys/outbox/' + name;
                if (Date.now() - (await stat(path)).mtimeMs > 300000)
                    await unlink(path);
            }
        }
        const sweep = () => void clearExpired().catch(() => console.error('Development outbox cleanup failed'));
        sweep();
        setInterval(sweep, 60000).unref();
        return async (email, purpose, code) => {
            await mkdir('keys/outbox', { recursive: true, mode: 0o700 });
            const name = createHash('sha256').update(email).digest('hex').slice(0, 16);
            await writeFile('keys/outbox/' + name + '-' + purpose + '.json', JSON.stringify({ email, purpose, ...(purpose === 'reset' ? { link: link(code) } : { code }), created: new Date() }), { mode: 0o600 });
        };
    }
    const env = z
        .object({
        SMTP_HOST: z.string().min(1),
        SMTP_PORT: z.coerce.number().int().positive().default(587),
        SMTP_USER: z.string().min(1),
        SMTP_PASS: z.string().min(1),
        SMTP_FROM: z.string().email(),
    })
        .parse(process.env);
    const transport = nodemailer.createTransport({
        host: env.SMTP_HOST,
        port: env.SMTP_PORT,
        secure: env.SMTP_PORT === 465,
        requireTLS: true,
        auth: { user: env.SMTP_USER, pass: env.SMTP_PASS },
        connectionTimeout: 8000,
        greetingTimeout: 8000,
        socketTimeout: 12000,
    });
    return async (email, purpose, code) => {
        if (purpose === 'reset') {
            const url = link(code);
            const message = 'This link expires in 5 minutes and can be used once. If you did not request a password reset, ignore this email.';
            await transport.sendMail({
                from: env.SMTP_FROM, to: email, subject: 'Reset your Peblo Notes password',
                text: 'Choose a new password for Peblo Notes: ' + url + '\n\n' + message,
                html: '<h2>Reset your Peblo Notes password</h2><p><a href="' + url + '">Choose a new password</a></p><p>' + message + '</p>',
            });
            return;
        }
        await transport.sendMail({
            from: env.SMTP_FROM,
            to: email,
            subject: purpose === 'register' ? 'Verify your Peblo Notes email' : 'Your ' + purpose + ' verification code',
            text: 'Your ' +
                purpose +
                ' code is ' +
                code +
                '. It expires in five minutes. Do not share this code. If you did not request it, ignore this email.',
        });
    };
}
