import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { resetFirebaseKeyCacheForTests, verifyFirebaseIdToken } from '../src/firebase-auth.js';

const projectId = 'satellite-test';
const now = Math.floor(Date.now() / 1000);
const b64url = bytes => Buffer.from(bytes).toString('base64url');
const b64json = value => b64url(Buffer.from(JSON.stringify(value)));

async function fixture() {
  resetFirebaseKeyCacheForTests();
  const pair = await webcrypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const publicJwk = await webcrypto.subtle.exportKey('jwk', pair.publicKey);
  Object.assign(publicJwk, { kid: 'test-key', alg: 'RS256', use: 'sig' });
  const claims = { aud: projectId, iss: `https://securetoken.google.com/${projectId}`, sub: 'member_uid', iat: now, exp: now + 3600, auth_time: now, email: 'member@example.test', firebase: { sign_in_provider: 'anonymous' } };
  const header = b64json({ alg: 'RS256', kid: 'test-key', typ: 'JWT' });
  const payload = b64json(claims);
  const data = new TextEncoder().encode(`${header}.${payload}`);
  const signature = await webcrypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, data);
  const token = `${header}.${payload}.${b64url(signature)}`;
  const fetchImpl = async (url, init = {}) => {
    if (String(url).includes('service_accounts/v1/jwk/')) return new Response(JSON.stringify({ keys: [publicJwk] }), { headers: { 'cache-control': 'max-age=3600' } });
    if (String(url).includes('accounts:lookup')) return new Response(JSON.stringify({ users: [{ localId: claims.sub, disabled: false, validSince: String(now - 10) }] }));
    throw new Error(`Unexpected auth request ${url}`);
  };
  return { token, claims, fetchImpl, env: { FIREBASE_PROJECT_ID: projectId, FIREBASE_WEB_API_KEY: 'public-test-key' } };
}

test('valid Firebase token signature and Auth account status are checked', async () => {
  const f = await fixture();
  const identity = await verifyFirebaseIdToken(f.token, f.env, f.fetchImpl, now);
  assert.equal(identity.uid, 'member_uid');
  assert.equal(identity.provider, 'anonymous');
});

test('forged signature and expired claims are rejected', async () => {
  const f = await fixture();
  const forged = `${f.token.slice(0, f.token.lastIndexOf('.') + 1)}${b64url(new Uint8Array(256))}`;
  await assert.rejects(() => verifyFirebaseIdToken(forged, f.env, f.fetchImpl, now), /signature is invalid/i);
  const expiredClaims = { ...f.claims, exp: now - 120 };
  const header = b64json({ alg: 'RS256', kid: 'test-key' });
  const payload = b64json(expiredClaims);
  await assert.rejects(() => verifyFirebaseIdToken(`${header}.${payload}.bogus`, f.env, f.fetchImpl, now), /claims are invalid or expired/i);
});

test('disabled Firebase Auth account is rejected after signature verification', async () => {
  const f = await fixture();
  const baseFetch = f.fetchImpl;
  f.fetchImpl = async (url, init) => String(url).includes('accounts:lookup')
    ? new Response(JSON.stringify({ users: [{ localId: 'member_uid', disabled: true }] }))
    : baseFetch(url, init);
  await assert.rejects(() => verifyFirebaseIdToken(f.token, f.env, f.fetchImpl, now), /account is unavailable/i);
});
