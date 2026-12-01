const CODE_PATTERN = /^SATELLITE-[A-F0-9]{36}$/;
const INVITE_ID_PATTERN = /^[a-f0-9]{64}$/;
const UID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
const MAX_INVITES = 500;
const MAX_REQUESTS = 500;
const MAX_USERS = 500;
const MAX_RATE_UIDS = 2_000;
const MAX_STATE_BYTES = 350_000;
const MAX_EXPIRY_MS = 365 * 24 * 60 * 60 * 1000;
const RATE_WINDOW_MS = 15 * 60 * 1000;
const RATE_RETENTION_MS = 24 * 60 * 60 * 1000;
const RESERVED_KEYS = new Set(['__proto__', 'prototype', 'constructor']);

export class OrbitError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function emptyAccessState() {
  return { schemaVersion: 1, inviteCodes: {}, pendingRequests: {}, users: {}, rateLimits: {} };
}

export function normalizeInviteCode(value) {
  if (typeof value !== 'string') return null;
  const normalized = value.trim().toUpperCase();
  return CODE_PATTERN.test(normalized) ? normalized : null;
}

export function makeInviteCode(randomBytes = secureRandomBytes) {
  const bytes = randomBytes(18);
  const hex = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
  return `SATELLITE-${hex}`;
}

function secureRandomBytes(size) {
  return crypto.getRandomValues(new Uint8Array(size));
}

export async function digestInviteCode(code) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(code));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
}

export function validateInviteLimits(expiresAt, maxUses, now = Date.now()) {
  if (!Number.isFinite(expiresAt) || expiresAt <= now || expiresAt > now + MAX_EXPIRY_MS) {
    throw new OrbitError(400, 'INVALID_INPUT', 'Expiry must be in the future and within one year.');
  }
  if (!Number.isInteger(maxUses) || maxUses < 1 || maxUses > 1000) {
    throw new OrbitError(400, 'INVALID_INPUT', 'Maximum uses must be a whole number from 1 to 1,000.');
  }
}

export function inviteStatus(invite, now = Date.now()) {
  if (invite?.revoked === true) return 'revoked';
  if (!invite || !Number.isFinite(Number(invite.expiresAt)) || Number(invite.expiresAt) <= now) return 'expired';
  if (Number(invite.usedCount || 0) >= Number(invite.maxUses || 0)) return 'exhausted';
  return 'active';
}

function copyState(rawState) {
  const state = rawState && typeof rawState === 'object' ? structuredClone(rawState) : emptyAccessState();
  if (state.schemaVersion !== 1) throw new OrbitError(503, 'STATE_VERSION', 'Access data has an unsupported schema version.');
  for (const key of ['inviteCodes', 'pendingRequests', 'users', 'rateLimits']) {
    if (!state[key] || typeof state[key] !== 'object' || Array.isArray(state[key])) state[key] = {};
  }
  return state;
}

function checkStateCapacity(state) {
  if (Object.keys(state.inviteCodes).length > MAX_INVITES ||
      Object.keys(state.pendingRequests).length > MAX_REQUESTS ||
      Object.keys(state.users).length > MAX_USERS ||
      Object.keys(state.rateLimits).length > MAX_RATE_UIDS) {
    throw new OrbitError(507, 'STATE_CAPACITY', 'SATELLITE access storage reached its configured limit.');
  }
  const size = new TextEncoder().encode(JSON.stringify(state)).byteLength;
  if (size > MAX_STATE_BYTES) throw new OrbitError(507, 'STATE_CAPACITY', 'SATELLITE access data exceeds the safe transaction size.');
}

function errorResult(error) {
  if (error instanceof OrbitError) return { status: error.status, body: { code: error.code, message: error.message } };
  return { status: 500, body: { code: 'INTERNAL', message: 'The service could not complete the request.' } };
}

function cleanOldRateLimits(state, now) {
  for (const [uid, limits] of Object.entries(state.rateLimits)) {
    for (const [kind, limit] of Object.entries(limits || {})) {
      if (!limit || now - Number(limit.windowStartedAt || 0) > RATE_RETENTION_MS) delete limits[kind];
    }
    if (!Object.keys(limits || {}).length) delete state.rateLimits[uid];
  }
}

function applyRateLimit(state, uid, isAdmin, now) {
  const kind = isAdmin ? 'admin' : 'member';
  cleanOldRateLimits(state, now);
  if (!state.rateLimits[uid] && Object.keys(state.rateLimits).length >= MAX_RATE_UIDS) {
    throw new OrbitError(503, 'RATE_STORAGE_FULL', 'Rate-limit storage is full. Retry later.');
  }
  const max = isAdmin ? 40 : 5;
  const current = state.rateLimits[uid]?.[kind];
  if (current && now - current.windowStartedAt < RATE_WINDOW_MS && current.count >= max) {
    return false;
  }
  if (!state.rateLimits[uid]) state.rateLimits[uid] = {};
  if (!current || now - current.windowStartedAt >= RATE_WINDOW_MS) {
    state.rateLimits[uid][kind] = { windowStartedAt: now, count: 1 };
  } else {
    state.rateLimits[uid][kind] = { ...current, count: current.count + 1 };
  }
  return true;
}

function requireBodyObject(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new OrbitError(400, 'INVALID_INPUT', 'Send a JSON object.');
  }
}

function formatInviteSummary(id, invite, now) {
  return {
    id,
    codePreview: `SATELLITE-••••-${invite.codeSuffix || '????'}`,
    createdAt: invite.createdAt,
    createdBy: invite.createdBy,
    expiresAt: invite.expiresAt,
    maxUses: invite.maxUses,
    usedCount: invite.usedCount || 0,
    revoked: invite.revoked === true,
    status: inviteStatus(invite, now)
  };
}

async function runOperation(state, action, identity, body, now, randomBytes) {
  requireBodyObject(body);
  if (!identity || !UID_PATTERN.test(String(identity.uid || '')) || RESERVED_KEYS.has(identity.uid)) {
    throw new OrbitError(401, 'UNAUTHORIZED', 'Firebase account identifier is invalid.');
  }
  const adminActions = new Set(['generateInvite', 'revokeInvite', 'listInviteCodes', 'listPendingRequests', 'approveRequest', 'rejectRequest']);
  const admin = adminActions.has(action);
  const next = copyState(state);
  const rateAllowed = applyRateLimit(next, identity.uid, admin, now);
  if (!rateAllowed) return { state: next, write: false, result: { status: 429, body: { code: 'RATE_LIMITED', message: 'Too many attempts. Wait and try again.' } } };

  const rateLimitedState = structuredClone(next);
  try {
    let result;
    if (action === 'generateInvite') {
      const expiresAt = Number(body.expiresAt);
      const maxUses = Number(body.maxUses);
      validateInviteLimits(expiresAt, maxUses, now);
      if (Object.keys(next.inviteCodes).length >= MAX_INVITES) throw new OrbitError(507, 'STATE_CAPACITY', 'Invite capacity reached.');
      let inviteCode;
      let inviteId;
      for (let attempt = 0; attempt < 5; attempt++) {
        inviteCode = makeInviteCode(randomBytes);
        inviteId = await digestInviteCode(inviteCode);
        if (!next.inviteCodes[inviteId]) break;
        inviteId = null;
      }
      if (!inviteId) throw new OrbitError(503, 'RETRY', 'Could not allocate a unique invite code. Try again.');
      const invite = {
        codeSuffix: inviteCode.slice(-4), createdAt: now, createdBy: identity.uid,
        expiresAt, maxUses, usedCount: 0, revoked: false
      };
      next.inviteCodes[inviteId] = invite;
      result = { inviteCode, invite: formatInviteSummary(inviteId, invite, now) };
    } else if (action === 'revokeInvite') {
      const inviteId = String(body.inviteId || '').toLowerCase();
      if (!/^[a-f0-9]{64}$/.test(inviteId)) throw new OrbitError(400, 'INVALID_INPUT', 'Invite identifier is invalid.');
      const invite = next.inviteCodes[inviteId];
      if (!invite) throw new OrbitError(404, 'NOT_FOUND', 'Invite code not found.');
      if (!invite.revoked) next.inviteCodes[inviteId] = { ...invite, revoked: true, revokedAt: now };
      result = { status: 'revoked', inviteId };
    } else if (action === 'listInviteCodes') {
      const invites = Object.entries(next.inviteCodes)
        .map(([id, invite]) => formatInviteSummary(id, invite, now))
        .sort((a, b) => b.createdAt - a.createdAt)
        .slice(0, 200);
      result = { invites, truncated: Object.keys(next.inviteCodes).length > invites.length };
    } else if (action === 'requestAccess') {
      const displayName = String(body.displayName || '').trim().replace(/\s+/g, ' ');
      const inviteCode = normalizeInviteCode(body.inviteCode);
      if (!displayName || [...displayName].length > 32 || /[\u0000-\u001f\u007f]/.test(displayName)) {
        throw new OrbitError(400, 'INVALID_INPUT', 'Display name must be 1 to 32 printable characters.');
      }
      if (!inviteCode) throw new OrbitError(400, 'INVALID_INVITE', 'Invite code is invalid.');
      if (next.pendingRequests[identity.uid] || next.users[identity.uid]?.status === 'active') {
        throw new OrbitError(409, 'ALREADY_SUBMITTED', 'An access request already exists for this account.');
      }
      if (Object.keys(next.pendingRequests).length >= MAX_REQUESTS || Object.keys(next.users).length >= MAX_USERS) {
        throw new OrbitError(507, 'STATE_CAPACITY', 'Access request capacity reached.');
      }
      const inviteId = await digestInviteCode(inviteCode);
      const invite = next.inviteCodes[inviteId];
      if (!invite) throw new OrbitError(400, 'INVALID_INVITE', 'Invite code is invalid.');
      if (invite.revoked) throw new OrbitError(400, 'INVITE_REVOKED', 'Invite code has been revoked.');
      if (invite.expiresAt <= now) throw new OrbitError(400, 'INVITE_EXPIRED', 'Invite code has expired.');
      if (invite.usedCount >= invite.maxUses) throw new OrbitError(400, 'INVITE_EXHAUSTED', 'Invite code has reached its maximum uses.');
      next.inviteCodes[inviteId] = { ...invite, usedCount: invite.usedCount + 1, lastUsedAt: now };
      const request = { uid: identity.uid, displayName, status: 'pending', createdAt: now, reviewedAt: null, reviewedBy: null };
      next.pendingRequests[identity.uid] = request;
      next.users[identity.uid] = { displayName, status: 'pending', createdAt: now };
      result = { uid: identity.uid, status: 'pending', createdAt: now };
    } else if (action === 'listPendingRequests') {
      const requests = Object.values(next.pendingRequests)
        .sort((a, b) => b.createdAt - a.createdAt)
        .slice(0, 200)
        .map(request => ({
          uid: request.uid, displayName: request.displayName, status: request.status,
          createdAt: request.createdAt, reviewedAt: request.reviewedAt || null, reviewedBy: request.reviewedBy || null
        }));
      result = { requests, truncated: Object.keys(next.pendingRequests).length > requests.length };
    } else if (action === 'approveRequest' || action === 'rejectRequest') {
      const requestUid = String(body.requestUid || '');
      if (!UID_PATTERN.test(requestUid)) throw new OrbitError(400, 'INVALID_INPUT', 'Request identifier is invalid.');
      if (requestUid === identity.uid) throw new OrbitError(403, 'SELF_REVIEW', 'You cannot review your own request.');
      const request = Object.hasOwn(next.pendingRequests, requestUid) ? next.pendingRequests[requestUid] : null;
      if (!request) throw new OrbitError(404, 'NOT_FOUND', 'Access request not found.');
      const decision = action === 'approveRequest' ? 'approved' : 'rejected';
      if (request.status === decision) {
        result = { uid: requestUid, status: decision, idempotent: true };
      } else {
        if (request.status !== 'pending') throw new OrbitError(409, 'REQUEST_ALREADY_REVIEWED', 'This request has already been reviewed.');
        next.pendingRequests[requestUid] = { ...request, status: decision, reviewedAt: now, reviewedBy: identity.uid };
        next.users[requestUid] = {
          ...(next.users[requestUid] || {}), displayName: request.displayName,
          status: decision === 'approved' ? 'active' : 'rejected', createdAt: request.createdAt,
          ...(decision === 'approved' ? { approvedAt: now } : { rejectedAt: now })
        };
        result = { uid: requestUid, status: decision, reviewedAt: now };
      }
    } else {
      throw new OrbitError(404, 'NOT_FOUND', 'Endpoint not found.');
    }

    try { checkStateCapacity(next); }
    catch (error) { return { state: rateLimitedState, write: true, result: errorResult(error) }; }
    return { state: next, write: true, result: { status: 200, body: result } };
  } catch (error) {
    return { state: rateLimitedState, write: true, result: errorResult(error) };
  }
}

export async function mutateAccessState(state, action, identity, body, now = Date.now(), randomBytes = secureRandomBytes) {
  return runOperation(state, action, identity, body, now, randomBytes);
}

export const ACCESS_STATE_LIMITS = Object.freeze({ MAX_INVITES, MAX_REQUESTS, MAX_USERS, MAX_RATE_UIDS, MAX_STATE_BYTES });
