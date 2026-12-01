#!/usr/bin/env node
// Local operator helper. Credentials and ID tokens remain in this process only.
import readline from 'node:readline/promises';
import { stdin, stdout } from 'node:process';

const baseUrl = (process.env.SATELLITE_WORKER_URL || 'https://satellite-backend.xyzhere244.workers.dev').replace(/\/$/, '');
const apiKey = process.env.FIREBASE_WEB_API_KEY;
if (!apiKey) throw new Error('Set FIREBASE_WEB_API_KEY in the shell environment before using this CLI.');

async function promptSecret(rl, label) {
  if (!stdin.isTTY) throw new Error('Run this command in an interactive terminal so the password is not echoed.');
  stdout.write(`${label}: `);
  stdin.setRawMode(true);
  stdin.resume();
  let value = '';
  return new Promise((resolve, reject) => {
    const onData = chunk => {
      const char = chunk.toString();
      if (char === '\u0003') { cleanup(); reject(new Error('Cancelled.')); return; }
      if (char === '\r' || char === '\n') { cleanup(); stdout.write('\n'); resolve(value); return; }
      if (char === '\u007f') { value = value.slice(0, -1); return; }
      value += char;
    };
    const cleanup = () => { stdin.off('data', onData); stdin.setRawMode(false); };
    stdin.on('data', onData);
  });
}

async function main() {
  const rl = readline.createInterface({ input: stdin, output: stdout });
  try {
    const email = process.env.SATELLITE_ADMIN_EMAIL || await rl.question('Admin email: ');
    const password = await promptSecret(rl, 'Admin password');
    const signInResponse = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${encodeURIComponent(apiKey)}`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password, returnSecureToken: true })
    });
    const auth = await signInResponse.json();
    if (!signInResponse.ok || !auth.idToken) throw new Error('Firebase email/password sign-in failed.');
    const [command, ...args] = process.argv.slice(2);
    const actions = {
      'list-invites': ['listInviteCodes', {}],
      'list-requests': ['listPendingRequests', {}],
      generate: ['generateInvite', { expiresAt: Date.now() + Number(args[0] || 7) * 86_400_000, maxUses: Number(args[1] || 1) }],
      revoke: ['revokeInvite', { inviteId: args[0] }],
      approve: ['approveRequest', { requestUid: args[0] }],
      reject: ['rejectRequest', { requestUid: args[0] }]
    };
    if (!actions[command]) throw new Error('Usage: node admin-cli.mjs list-invites|list-requests|generate [days] [uses]|revoke <inviteId>|approve <uid>|reject <uid>');
    const [endpoint, body] = actions[command];
    if (['revoke', 'approve', 'reject'].includes(command) && !args[0]) throw new Error(`${command} requires an identifier.`);
    const response = await fetch(`${baseUrl}/${endpoint}`, {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${auth.idToken}` }, body: JSON.stringify(body)
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(`${result.code || response.status}: ${result.message || 'Worker rejected the operation.'}`);
    stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } finally { rl.close(); }
}

main().catch(error => { console.error(error.message); process.exitCode = 1; });
