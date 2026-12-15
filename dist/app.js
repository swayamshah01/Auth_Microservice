import express from 'express';
import { encryptedApi } from '@peblo/crypto/express';
import helmet from 'helmet';
import { initialize } from './models/user.js';
import { authRoutes } from './routes/auth.js';
export async function createApp(db, tokens, tx, security) {
    await initialize(db);
    const app = express();
    app.use(helmet());
    app.use(express.json({ limit: '32kb' }));
    app.use('/api', encryptedApi({ allowed: ['auth'], maxBytes: () => 8192 }));
    app.get('/', (_req, res) => {
        res.json({
            service: 'Authentication API',
            endpoints: {
                health: 'GET /health',
                requestCode: 'POST /api/auth/otp/request',
                passwordless: 'POST /api/auth/otp/login',
                checkReset: 'POST /api/auth/password/reset/check',
                reset: 'POST /api/auth/password/reset',
                change: 'POST /api/auth/password/change',
                verifyEmail: 'POST /api/auth/email/verify',
                refresh: 'POST /api/auth/refresh',
                logout: 'POST /api/auth/logout',
                logoutAll: 'POST /api/auth/logout-all',
                sessions: 'GET /api/auth/sessions',
                events: 'GET /api/auth/events',
                setupMFA: 'POST /api/auth/mfa/setup',
                enableMFA: 'POST /api/auth/mfa/enable',
                disableMFA: 'POST /api/auth/mfa/disable',
                register: 'POST /api/auth/register',
                login: 'POST /api/auth/login',
                profile: 'GET /api/auth/me (Bearer token required)',
                publicKeys: 'GET /.well-known/jwks.json',
            },
        });
    });
    app.get('/health', async (_req, res) => {
        await db.query('SELECT 1');
        res.json({ status: 'ok' });
    });
    app.get('/.well-known/jwks.json', (_req, res) => {
        res.json(tokens.jwks);
    });
    app.use('/api/auth', (_req, res, next) => {
        res.set('Cache-Control', 'no-store');
        next();
    }, authRoutes(db, tx, tokens, security));
    app.use('/api', (_req, res) => { res.status(404).json({ error: 'Unknown operation' }); });
    const handleError = (error, _req, res, _next) => {
        if (error.status >= 400 && error.status < 500) {
            res.status(error.status).json({ error: 'Invalid request body' });
            return;
        }
        console.error('Request failed', error.code ?? error.name);
        res.status(500).json({ error: 'Internal server error' });
    };
    app.use(handleError);
    return app;
}
