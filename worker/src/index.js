import { OrbitError, mutateAccessState } from './orbit.js';
import { verifyFirebaseIdToken } from './firebase-auth.js';
import { transactAccessState } from './firebase-database.js';

const ENDPOINTS = new Set([
  'generateInvite', 'revokeInvite', 'listInviteCodes', 'requestAccess',
  'listPendingRequests', 'approveRequest', 'rejectRequest'
]);
const ADMIN_ENDPOINTS = new Set([
  'generateInvite', 'revokeInvite', 'listInviteCodes', 'listPendingRequests', 'approveRequest', 'rejectRequest'
]);
const MAX_BODY_BYTES = 16_384;

function responseJson(status, body, corsOrigin = '') {
  const headers = new Headers({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  if (corsOrigin) {
    headers.set('access-control-allow-origin', corsOrigin);
    headers.set('vary', 'Origin');
    headers.set('access-control-allow-methods', 'POST, OPTIONS, GET');
    headers.set('access-control-allow-headers', 'Authorization, Content-Type');
    headers.set('access-control-max-age', '600');
  }
  return new Response(JSON.stringify(body), { status, headers });
}

function getCorsOrigin(request, env) {
  const origin = request.headers.get('origin');
  if (!origin) return '';
  const allowedOrigin = String(env.ALLOWED_ORIGIN || '').trim();
  if (!allowedOrigin || origin !== allowedOrigin) throw new OrbitError(403, 'ORIGIN_DENIED', 'This browser origin is not configured.');
  return allowedOrigin;
}

function adminUidSet(env) {
  return new Set(String(env.ADMIN_UIDS || '').split(',').map(uid => uid.trim()).filter(Boolean));
}

function bearerToken(request) {
  const match = /^Bearer\s+([^\s]+)$/i.exec(request.headers.get('authorization') || '');
  if (!match) throw new OrbitError(401, 'UNAUTHORIZED', 'Sign in is required.');
  return match[1];
}

async function readJsonBody(request) {
  const contentLength = Number(request.headers.get('content-length') || 0);
  if (contentLength > MAX_BODY_BYTES) throw new OrbitError(413, 'PAYLOAD_TOO_LARGE', 'Request is too large.');
  const text = await request.text();
  if (new TextEncoder().encode(text).byteLength > MAX_BODY_BYTES) throw new OrbitError(413, 'PAYLOAD_TOO_LARGE', 'Request is too large.');
  try { return JSON.parse(text); }
  catch { throw new OrbitError(400, 'INVALID_JSON', 'Request body must be valid JSON.'); }
}

function errorBody(error) {
  if (error instanceof OrbitError) return { status: error.status, body: { code: error.code, message: error.message } };
  return { status: 500, body: { code: 'INTERNAL', message: 'The service could not complete the request.' } };
}

/** Exported for tests; production calls use the Worker-bound Firebase and RTDB services. */
export async function handleRequest(request, env, dependencies = {}) {
  let corsOrigin = '';
  try {
    corsOrigin = getCorsOrigin(request, env);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(corsOrigin) });
    const url = new URL(request.url);
    if (url.pathname === '/health' && request.method === 'GET') {
      const configured = Boolean(env.FIREBASE_PROJECT_ID && env.FIREBASE_DATABASE_URL && env.FIREBASE_WEB_API_KEY && env.FIREBASE_SERVICE_ACCOUNT && env.ADMIN_UIDS);
      return responseJson(200, {
        service: 'SATELLITE ORBIT', ready: configured,
        browserOriginConfigured: Boolean(String(env.ALLOWED_ORIGIN || '').trim())
      }, corsOrigin);
    }
    const action = url.pathname.replace(/^\/+|\/+$/g, '');
    if (!ENDPOINTS.has(action)) throw new OrbitError(404, 'NOT_FOUND', 'Endpoint not found.');
    if (request.method !== 'POST') throw new OrbitError(405, 'METHOD_NOT_ALLOWED', 'Use POST for this endpoint.');
    const body = await readJsonBody(request);
    const identity = await (dependencies.verifyToken || verifyFirebaseIdToken)(bearerToken(request), env, dependencies.fetchImpl || fetch);
    if (ADMIN_ENDPOINTS.has(action)) {
      if (!adminUidSet(env).has(identity.uid) || identity.provider !== 'password') {
        throw new OrbitError(403, 'ADMIN_REQUIRED', 'A configured admin email/password account is required.');
      }
    } else if (identity.provider !== 'anonymous') {
      throw new OrbitError(403, 'ANONYMOUS_AUTH_REQUIRED', 'Use a Firebase anonymous member session to request access.');
    }

    const transact = dependencies.transact || transactAccessState;
    const outcome = await transact(env, state => mutateAccessState(state, action, identity, body));
    return responseJson(outcome.status, outcome.body, corsOrigin);
  } catch (error) {
    const result = errorBody(error);
    return responseJson(result.status, result.body, corsOrigin);
  }
}

function corsHeaders(origin) {
  const headers = new Headers();
  if (origin) {
    headers.set('access-control-allow-origin', origin);
    headers.set('vary', 'Origin');
    headers.set('access-control-allow-methods', 'POST, OPTIONS, GET');
    headers.set('access-control-allow-headers', 'Authorization, Content-Type');
    headers.set('access-control-max-age', '600');
  }
  return headers;
}

export default { fetch: handleRequest };
