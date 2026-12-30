import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import AdminForthAdapterKeycloakOauth2 from '../index.js';

const ISSUER = 'https://keycloak.example.com/realms/corp';
const { publicKey, privateKey } = await generateKeyPair('RS256');

async function signIn(useOpenIdConnect: boolean, claims: Record<string, unknown>) {
  const idToken = await new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256' })
    .setIssuer(ISSUER)
    .setAudience('client-id')
    .sign(privateKey);
  const responses: Record<string, unknown> = {
    [`${ISSUER}/protocol/openid-connect/token`]: { access_token: 'access-token', id_token: idToken },
    [`${ISSUER}/protocol/openid-connect/certs`]: { keys: [await exportJWK(publicKey)] },
    [`${ISSUER}/protocol/openid-connect/userinfo`]: claims,
  };
  vi.stubGlobal('fetch', vi.fn(async (url: string) => Response.json(responses[url])));
  const adapter = new AdminForthAdapterKeycloakOauth2({
    clientID: 'client-id',
    clientSecret: 'client-secret',
    keycloakUrl: 'https://keycloak.example.com',
    realm: 'corp',
    useOpenIdConnect,
  });
  return adapter.getTokenFromCode('code', 'https://admin.example.com/oauth/callback');
}

beforeEach(() => {
  vi.spyOn(console, 'warn').mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe.each([
  ['id_token', true],
  ['userinfo', false],
])('email from %s', (_source, useOpenIdConnect) => {
  it('is not returned until Keycloak verified it, as users can set any address on their own account', async () => {
    const userInfo = await signIn(useOpenIdConnect, { sub: 'user-1', email: 'admin@corp.com', email_verified: false });

    expect(console.warn).toHaveBeenCalledWith(expect.stringContaining('user-1 is not verified in Keycloak'));
    expect(userInfo.email).toBeUndefined();
    expect(userInfo.subject).toBe('user-1');
  });

  it('is returned when it is verified', async () => {
    const userInfo = await signIn(useOpenIdConnect, { sub: 'user-1', email: 'admin@corp.com', email_verified: true });

    expect(console.warn).not.toHaveBeenCalled();
    expect(userInfo.email).toBe('admin@corp.com');
  });
});
