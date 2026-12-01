import { ACCESS_STATE_LIMITS, OrbitError, emptyAccessState } from './orbit.js';

const TOKEN_URI = 'https://oauth2.googleapis.com/token';
const TOKEN_SCOPE = 'https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/firebase.database';
let oauthTokenCache = null;

function base64Url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlText(value) {
  return base64Url(new TextEncoder().encode(value));
}

function decodePrivateKey(pem) {
  const base64 = String(pem || '').replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----/g, '').replace(/\s/g, '');
  if (!base64) throw new OrbitError(503, 'DATABASE_AUTH_FAILURE', 'Service account private key is missing.');
  const binary = atob(base64);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

async function serviceAccountAccessToken(env, fetchImpl = fetch) {
  if (oauthTokenCache && oauthTokenCache.expiresAt > Date.now() + 60_000) return oauthTokenCache.token;
  let serviceAccount;
  try { serviceAccount = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT || ''); }
  catch { throw new OrbitError(503, 'DATABASE_AUTH_FAILURE', 'Cloudflare service account secret is missing or invalid.'); }
  if (!serviceAccount.client_email || !serviceAccount.private_key || serviceAccount.project_id !== env.FIREBASE_PROJECT_ID) {
    throw new OrbitError(503, 'DATABASE_AUTH_FAILURE', 'Cloudflare service account does not match the configured Firebase project.');
  }
  const tokenUri = serviceAccount.token_uri || TOKEN_URI;
  if (tokenUri !== TOKEN_URI) throw new OrbitError(503, 'DATABASE_AUTH_FAILURE', 'Service account OAuth token URL is not trusted.');
  const issuedAt = Math.floor(Date.now() / 1000);
  const header = base64UrlText(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = base64UrlText(JSON.stringify({
    iss: serviceAccount.client_email,
    scope: TOKEN_SCOPE,
    aud: TOKEN_URI,
    iat: issuedAt,
    exp: issuedAt + 3600
  }));
  const unsignedAssertion = `${header}.${payload}`;
  let assertion;
  try {
    const key = await crypto.subtle.importKey(
      'pkcs8', decodePrivateKey(serviceAccount.private_key),
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']
    );
    const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(unsignedAssertion));
    assertion = `${unsignedAssertion}.${base64Url(new Uint8Array(signature))}`;
  } catch {
    throw new OrbitError(503, 'DATABASE_AUTH_FAILURE', 'Service account key could not be used by the Worker.');
  }

  let response;
  try {
    response = await fetchImpl(TOKEN_URI, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion })
    });
  } catch {
    throw new OrbitError(503, 'DATABASE_AUTH_FAILURE', 'Google OAuth could not be reached.');
  }
  if (!response.ok) throw new OrbitError(503, 'DATABASE_AUTH_FAILURE', 'Google rejected the Worker service account.');
  let token;
  try { token = await response.json(); }
  catch { throw new OrbitError(503, 'DATABASE_AUTH_FAILURE', 'Google OAuth returned an invalid response.'); }
  if (!token.access_token || !Number(token.expires_in)) throw new OrbitError(503, 'DATABASE_AUTH_FAILURE', 'Google OAuth did not return an access token.');
  oauthTokenCache = { token: token.access_token, expiresAt: Date.now() + Number(token.expires_in) * 1000 };
  return oauthTokenCache.token;
}

function databaseBaseUrl(env) {
  let url;
  try { url = new URL(env.FIREBASE_DATABASE_URL); }
  catch { throw new OrbitError(503, 'CONFIGURATION', 'Firebase Realtime Database URL is not configured.'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.pathname !== '/' ||
      !(url.hostname.endsWith('.firebaseio.com') || url.hostname.endsWith('.firebasedatabase.app'))) {
    throw new OrbitError(503, 'CONFIGURATION', 'Firebase Realtime Database URL must use its HTTPS Firebase host.');
  }
  return url.origin;
}

function pathUrl(env, path) {
  const base = databaseBaseUrl(env);
  const encodedPath = path.split('/').filter(Boolean).map(encodeURIComponent).join('/');
  return `${base}/${encodedPath}.json`;
}

async function databaseFetch(env, path, init = {}, fetchImpl = fetch, tokenGetter = serviceAccountAccessToken) {
  const token = await tokenGetter(env, fetchImpl);
  let response;
  try {
    response = await fetchImpl(pathUrl(env, path), {
      ...init,
      headers: { ...(init.headers || {}), authorization: `Bearer ${token}` }
    });
  } catch {
    throw new OrbitError(503, 'DATABASE_UNAVAILABLE', 'Firebase Realtime Database could not be reached.');
  }
  if (response.status === 401 || response.status === 403) {
    oauthTokenCache = null;
    throw new OrbitError(503, 'DATABASE_AUTH_FAILURE', 'The Worker service account cannot access this Realtime Database.');
  }
  return response;
}

async function readJson(env, path, withEtag, fetchImpl, tokenGetter) {
  const response = await databaseFetch(env, path, {
    method: 'GET',
    headers: withEtag ? { 'x-firebase-etag': 'true' } : {}
  }, fetchImpl, tokenGetter);
  if (!response.ok) throw new OrbitError(503, 'DATABASE_UNAVAILABLE', 'Firebase Realtime Database read failed.');
  let value;
  try { value = await response.json(); }
  catch { throw new OrbitError(503, 'DATABASE_UNAVAILABLE', 'Firebase Realtime Database returned invalid data.'); }
  const etag = response.headers.get('etag');
  if (withEtag && !etag) throw new OrbitError(503, 'DATABASE_UNAVAILABLE', 'Realtime Database did not return a transaction ETag.');
  return { value, etag };
}

async function readLegacyState(env, fetchImpl, tokenGetter) {
  const [invites, requests, users, rateLimits] = await Promise.all([
    readJson(env, 'inviteCodes', false, fetchImpl, tokenGetter),
    readJson(env, 'pendingRequests', false, fetchImpl, tokenGetter),
    readJson(env, 'users', false, fetchImpl, tokenGetter),
    readJson(env, 'rateLimits', false, fetchImpl, tokenGetter)
  ]);
  return {
    schemaVersion: 1,
    inviteCodes: invites.value && typeof invites.value === 'object' ? invites.value : {},
    pendingRequests: requests.value && typeof requests.value === 'object' ? requests.value : {},
    users: users.value && typeof users.value === 'object' ? users.value : {},
    rateLimits: rateLimits.value && typeof rateLimits.value === 'object' ? rateLimits.value : {}
  };
}

function validateStateSize(state) {
  if (Object.keys(state.inviteCodes || {}).length > ACCESS_STATE_LIMITS.MAX_INVITES ||
      Object.keys(state.pendingRequests || {}).length > ACCESS_STATE_LIMITS.MAX_REQUESTS ||
      Object.keys(state.users || {}).length > ACCESS_STATE_LIMITS.MAX_USERS ||
      Object.keys(state.rateLimits || {}).length > ACCESS_STATE_LIMITS.MAX_RATE_UIDS ||
      new TextEncoder().encode(JSON.stringify(state)).byteLength > ACCESS_STATE_LIMITS.MAX_STATE_BYTES) {
    throw new OrbitError(507, 'STATE_CAPACITY', 'Access data exceeds the Worker transaction capacity. Review the migration data before retrying.');
  }
}

/**
 * Conditional PUT at one bounded `/satelliteAccess` node is the transaction boundary.
 * This lets invite consumption and request creation commit together without a Durable Object.
 */
export async function transactAccessState(env, updater, options = {}) {
  const fetchImpl = options.fetchImpl || fetch;
  const tokenGetter = options.tokenGetter || serviceAccountAccessToken;
  const maxRetries = options.maxRetries || 6;
  for (let attempt = 0; attempt < maxRetries; attempt++) {
    const current = await readJson(env, 'satelliteAccess', true, fetchImpl, tokenGetter);
    let state = current.value;
    if (state === null) state = await readLegacyState(env, fetchImpl, tokenGetter);
    else if (!state || state.schemaVersion !== 1) throw new OrbitError(503, 'STATE_VERSION', 'Access data has an unsupported schema version.');
    if (!state.inviteCodes || !state.pendingRequests || !state.users || !state.rateLimits) {
      throw new OrbitError(503, 'STATE_VERSION', 'Access data is missing required records.');
    }
    const outcome = await updater(state);
    if (!outcome.write) return outcome.result;
    validateStateSize(outcome.state);
    const response = await databaseFetch(env, 'satelliteAccess', {
      method: 'PUT',
      headers: { 'content-type': 'application/json', 'if-match': current.etag },
      body: JSON.stringify(outcome.state)
    }, fetchImpl, tokenGetter);
    if (response.status === 412) continue;
    if (!response.ok) throw new OrbitError(503, 'DATABASE_UNAVAILABLE', 'Firebase Realtime Database write failed.');
    return outcome.result;
  }
  throw new OrbitError(503, 'STATE_CONTENTION', 'Access data changed repeatedly. Retry the request.');
}

export function resetDatabaseTokenCacheForTests() {
  oauthTokenCache = null;
}
