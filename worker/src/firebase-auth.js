import { OrbitError } from './orbit.js';

const SIGNING_KEYS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
let signingKeysCache = null;

function decodeBase64Url(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
  const binary = atob(base64);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function decodeJsonPart(value) {
  try { return JSON.parse(new TextDecoder().decode(decodeBase64Url(value))); }
  catch { throw new OrbitError(401, 'UNAUTHORIZED', 'Firebase sign-in token is malformed.'); }
}

async function fetchSigningKeys(fetchImpl, forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && signingKeysCache && signingKeysCache.expiresAt > now) return signingKeysCache.keys;
  let response;
  try { response = await fetchImpl(SIGNING_KEYS_URL, { cf: { cacheTtl: 300, cacheEverything: true } }); }
  catch { throw new OrbitError(503, 'AUTH_UNAVAILABLE', 'Firebase token verification is temporarily unavailable.'); }
  if (!response.ok) throw new OrbitError(503, 'AUTH_UNAVAILABLE', 'Firebase token verification is temporarily unavailable.');
  let document;
  try { document = await response.json(); }
  catch { throw new OrbitError(503, 'AUTH_UNAVAILABLE', 'Firebase signing keys could not be loaded.'); }
  const maxAge = Number(/max-age=(\d+)/i.exec(response.headers.get('cache-control') || '')?.[1] || 3600);
  signingKeysCache = { keys: Array.isArray(document.keys) ? document.keys : [], expiresAt: now + Math.min(maxAge, 21_600) * 1000 };
  return signingKeysCache.keys;
}

async function checkAccountStatus(token, claims, env, fetchImpl) {
  if (!env.FIREBASE_WEB_API_KEY) throw new OrbitError(503, 'CONFIGURATION', 'The Firebase Web API key is not configured on the Worker.');
  const url = new URL('https://identitytoolkit.googleapis.com/v1/accounts:lookup');
  url.searchParams.set('key', env.FIREBASE_WEB_API_KEY);
  let response;
  try {
    response = await fetchImpl(url, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ idToken: token })
    });
  } catch {
    throw new OrbitError(503, 'AUTH_UNAVAILABLE', 'Firebase account status could not be checked.');
  }
  if (response.status === 400 || response.status === 401 || response.status === 403) {
    throw new OrbitError(401, 'UNAUTHORIZED', 'Firebase sign-in is invalid or expired.');
  }
  if (!response.ok) throw new OrbitError(503, 'AUTH_UNAVAILABLE', 'Firebase account status could not be checked.');
  let result;
  try { result = await response.json(); }
  catch { throw new OrbitError(503, 'AUTH_UNAVAILABLE', 'Firebase account status could not be checked.'); }
  const account = result.users?.[0];
  if (!account || account.localId !== claims.sub || account.disabled === true) {
    throw new OrbitError(401, 'UNAUTHORIZED', 'Firebase account is unavailable.');
  }
  const validSince = Number(account.validSince || 0);
  if (Number.isFinite(validSince) && claims.iat < validSince) {
    throw new OrbitError(401, 'TOKEN_REVOKED', 'Firebase sign-in was revoked. Sign in again.');
  }
}

/** Verify Firebase RS256 token claims/signature, then query Auth for disabled and revoked status. */
export async function verifyFirebaseIdToken(token, env, fetchImpl = fetch, nowSeconds = Math.floor(Date.now() / 1000)) {
  if (typeof token !== 'string' || token.length > 12_000) throw new OrbitError(401, 'UNAUTHORIZED', 'A Firebase ID token is required.');
  const parts = token.split('.');
  if (parts.length !== 3) throw new OrbitError(401, 'UNAUTHORIZED', 'Firebase sign-in token is malformed.');
  const header = decodeJsonPart(parts[0]);
  const claims = decodeJsonPart(parts[1]);
  if (header.alg !== 'RS256' || typeof header.kid !== 'string' || header.crit) {
    throw new OrbitError(401, 'UNAUTHORIZED', 'Firebase sign-in token uses an unsupported signature.');
  }
  const projectId = String(env.FIREBASE_PROJECT_ID || '');
  if (!projectId) throw new OrbitError(503, 'CONFIGURATION', 'Firebase project ID is not configured on the Worker.');
  if (claims.aud !== projectId || claims.iss !== `https://securetoken.google.com/${projectId}` ||
      typeof claims.sub !== 'string' || !claims.sub || claims.sub.length > 128 ||
      !Number.isFinite(claims.iat) || !Number.isFinite(claims.exp) || !Number.isFinite(claims.auth_time) ||
      claims.iat > nowSeconds + 60 || claims.exp <= nowSeconds - 60 || claims.auth_time > nowSeconds + 60) {
    throw new OrbitError(401, 'UNAUTHORIZED', 'Firebase sign-in token claims are invalid or expired.');
  }
  let keys = await fetchSigningKeys(fetchImpl);
  let jwk = keys.find(key => key.kid === header.kid && key.kty === 'RSA' && key.alg === 'RS256' && key.use === 'sig');
  if (!jwk) {
    keys = await fetchSigningKeys(fetchImpl, true);
    jwk = keys.find(key => key.kid === header.kid && key.kty === 'RSA' && key.alg === 'RS256' && key.use === 'sig');
  }
  if (!jwk) {
    throw new OrbitError(401, 'UNAUTHORIZED', 'Firebase token signing key is not recognized.');
  }
  let validSignature = false;
  try {
    const publicKey = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    validSignature = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', publicKey, decodeBase64Url(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
  } catch {
    throw new OrbitError(401, 'UNAUTHORIZED', 'Firebase sign-in token signature is invalid.');
  }
  if (!validSignature) throw new OrbitError(401, 'UNAUTHORIZED', 'Firebase sign-in token signature is invalid.');
  await checkAccountStatus(token, claims, env, fetchImpl);
  return {
    uid: claims.sub,
    provider: claims.firebase?.sign_in_provider || '',
    email: claims.email || '',
    issuedAt: claims.iat
  };
}

export function resetFirebaseKeyCacheForTests() {
  signingKeysCache = null;
}
