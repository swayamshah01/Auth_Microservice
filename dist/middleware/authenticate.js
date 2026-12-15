export function authenticate(tokens) {
    return async (req, res, next) => {
        const token = req.get('authorization')?.match(/^Bearer (\S+)$/i)?.[1];
        const auth = token && (await tokens.verify(token).catch(() => null));
        if (!auth) {
            res.set('WWW-Authenticate', 'Bearer').status(401).json({ error: 'Valid access token required' });
            return;
        }
        res.locals.auth = auth;
        next();
    };
}
