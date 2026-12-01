import test from 'node:test';
import assert from 'node:assert/strict';
import { handleRequest } from '../src/index.js';
import { digestInviteCode, emptyAccessState, makeInviteCode, mutateAccessState, OrbitError } from '../src/orbit.js';
import { transactAccessState } from '../src/firebase-database.js';

const member = { uid: 'member_1', provider: 'anonymous' };
const admin = { uid: 'admin_1', provider: 'password' };
const configured = { ALLOWED_ORIGIN: 'https://example.github.io', ADMIN_UIDS: 'admin_1' };

function request(path, { method = 'POST', origin, token = 'test-token', body = {} } = {}) {
  return new Request(`https://worker.test/${path}`, {
    method, headers: { ...(origin ? { Origin: origin } : {}), ...(method === 'POST' ? { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` } : {}) },
    ...(method === 'POST' ? { body: JSON.stringify(body) } : {})
  });
}

test('browser origin is denied while unset and mismatch is rejected', async () => {
  const verifyToken = async () => member;
  const unset = await handleRequest(request('requestAccess', { origin: 'https://example.github.io' }), {}, { verifyToken });
  assert.equal(unset.status, 403);
  const wrong = await handleRequest(request('requestAccess', { origin: 'https://evil.example' }), configured, { verifyToken });
  assert.equal(wrong.status, 403);
  const right = await handleRequest(request('requestAccess', { origin: configured.ALLOWED_ORIGIN }), configured, { verifyToken, transact: async () => ({ status: 200, body: { status: 'pending' } }) });
  assert.equal(right.headers.get('access-control-allow-origin'), configured.ALLOWED_ORIGIN);
  assert.equal(right.status, 200);
});

test('admin routes require allowlisted password identity; member route requires anonymous identity', async () => {
  const denied = await handleRequest(request('listInviteCodes'), configured, { verifyToken: async () => member });
  assert.equal(denied.status, 403);
  const adminDenied = await handleRequest(request('listInviteCodes'), configured, { verifyToken: async () => ({ ...admin, uid: 'other_uid' }) });
  assert.equal(adminDenied.status, 403);
  const memberDenied = await handleRequest(request('requestAccess'), configured, { verifyToken: async () => admin });
  assert.equal(memberDenied.status, 403);
});

test('invalid Firebase tokens and malformed input produce controlled errors', async () => {
  const invalid = await handleRequest(request('requestAccess'), configured, { verifyToken: async () => { throw new OrbitError(401, 'UNAUTHORIZED', 'invalid token'); } });
  assert.equal(invalid.status, 401);
  const noToken = await handleRequest(new Request('https://worker.test/requestAccess', { method: 'POST', body: '{}' }), configured);
  assert.equal(noToken.status, 401);
});

test('invite generation and access request validate expiry, code, and duplicate UID', async () => {
  const now = Date.now();
  const state = emptyAccessState();
  const generated = await mutateAccessState(state, 'generateInvite', admin, { expiresAt: now + 60_000, maxUses: 1 }, now);
  assert.equal(generated.result.status, 200);
  const inviteCode = generated.result.body.inviteCode;
  assert.match(inviteCode, /^SATELLITE-[A-F0-9]{36}$/);
  const requested = await mutateAccessState(generated.state, 'requestAccess', member, { displayName: 'A Member', inviteCode }, now + 1);
  assert.equal(requested.result.status, 200);
  assert.equal(requested.state.inviteCodes[await digestInviteCode(inviteCode)].usedCount, 1);
  const duplicate = await mutateAccessState(requested.state, 'requestAccess', member, { displayName: 'Again', inviteCode }, now + 2);
  assert.equal(duplicate.result.body.code, 'ALREADY_SUBMITTED');
  const invalid = await mutateAccessState(emptyAccessState(), 'requestAccess', { uid: 'other', provider: 'anonymous' }, { displayName: 'Other', inviteCode }, now);
  assert.equal(invalid.result.body.code, 'INVALID_INVITE');
});

test('expired and exhausted invites are rejected; self-review and double review are denied', async () => {
  const now = Date.now();
  const state = emptyAccessState();
  const code = makeInviteCode();
  const id = await digestInviteCode(code);
  state.inviteCodes[id] = { codeSuffix: code.slice(-4), createdAt: now - 1000, createdBy: admin.uid, expiresAt: now - 1, maxUses: 1, usedCount: 0, revoked: false };
  const expired = await mutateAccessState(state, 'requestAccess', member, { displayName: 'Member', inviteCode: code }, now);
  assert.equal(expired.result.body.code, 'INVITE_EXPIRED');
  state.inviteCodes[id] = { ...state.inviteCodes[id], expiresAt: now + 60_000, usedCount: 1 };
  const exhausted = await mutateAccessState(state, 'requestAccess', member, { displayName: 'Member', inviteCode: code }, now);
  assert.equal(exhausted.result.body.code, 'INVITE_EXHAUSTED');
  state.pendingRequests.admin_1 = { uid: 'admin_1', displayName: 'Admin', status: 'pending', createdAt: now };
  const self = await mutateAccessState(state, 'approveRequest', admin, { requestUid: 'admin_1' }, now);
  assert.equal(self.result.body.code, 'SELF_REVIEW');
  state.pendingRequests.member_2 = { uid: 'member_2', displayName: 'Member', status: 'pending', createdAt: now };
  const approved = await mutateAccessState(state, 'approveRequest', admin, { requestUid: 'member_2' }, now);
  assert.equal(approved.state.users.member_2.status, 'active');
  const rejectedAfter = await mutateAccessState(approved.state, 'rejectRequest', admin, { requestUid: 'member_2' }, now + 1);
  assert.equal(rejectedAfter.result.body.code, 'REQUEST_ALREADY_REVIEWED');
});

test('conditional RTDB transaction retries ETag conflicts and atomically consumes one invite', async () => {
  const now = Date.now();
  const code = makeInviteCode();
  const inviteId = await digestInviteCode(code);
  let state = emptyAccessState();
  state.inviteCodes[inviteId] = { codeSuffix: code.slice(-4), createdAt: now, createdBy: admin.uid, expiresAt: now + 60_000, maxUses: 1, usedCount: 0, revoked: false };
  let etag = 0;
  const fetchImpl = async (url, init = {}) => {
    if (init.method === 'GET') return new Response(JSON.stringify(state), { headers: { etag: `"${etag}"` } });
    if (init.headers['if-match'] !== `"${etag}"`) return new Response('', { status: 412 });
    state = JSON.parse(init.body); etag++;
    return new Response('null', { status: 200 });
  };
  const options = { fetchImpl, tokenGetter: async () => 'oauth', maxRetries: 10 };
  const run = uid => transactAccessState({ FIREBASE_DATABASE_URL: 'https://demo-default-rtdb.firebaseio.com' }, current => mutateAccessState(current, 'requestAccess', { uid, provider: 'anonymous' }, { displayName: uid, inviteCode: code }, now), options);
  const outcomes = await Promise.all([run('member_a'), run('member_b')]);
  assert.equal(outcomes.filter(item => item.status === 200).length, 1);
  assert.equal(state.inviteCodes[inviteId].usedCount, 1);
  assert.equal(Object.keys(state.pendingRequests).length, 1);
});
