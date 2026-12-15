import { createPrivateKey, createPublicKey, randomUUID } from 'node:crypto';
import { calculateJwkThumbprint, jwtVerify, SignJWT } from 'jose';
export async function createTokens(pem, issuer, audience) {
    const privateKey = createPrivateKey(pem);
    const publicKey = createPublicKey(privateKey);
    const jwk = publicKey.export({ format: 'jwk' });
    const kid = await calculateJwkThumbprint(jwk);
    const alg = 'RS256';
    const typ = 'at+jwt';
    const expiresIn = 900;
    return {
        jwks: { keys: [{ ...jwk, kid, alg, use: 'sig' }] },
        async issue(userId, sid) {
            const access_token = await new SignJWT({ sid })
                .setProtectedHeader({ alg, kid, typ })
                .setSubject(userId)
                .setIssuer(issuer)
                .setAudience([issuer, audience])
                .setJti(randomUUID())
                .setIssuedAt()
                .setExpirationTime(Math.floor(Date.now() / 1000) + expiresIn)
                .sign(privateKey);
            return { access_token, token_type: 'Bearer', expires_in: expiresIn };
        },
        async verify(token) {
            const { payload } = await jwtVerify(token, publicKey, {
                issuer,
                audience: issuer,
                algorithms: [alg],
                typ,
                requiredClaims: ['sub', 'exp', 'iat', 'sid'],
            });
            return { userId: payload.sub, sid: payload.sid };
        },
    };
}
