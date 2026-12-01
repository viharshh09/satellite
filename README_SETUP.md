# SATELLITE ORBIT — Cloudflare Worker setup

ORBIT moves invite validation and approval operations to the existing Cloudflare Worker. The GitHub Pages file uses Firebase Anonymous Authentication for member identity and reads only the signed-in member's request status. The admin interface is a private command-line tool; the public page has no admin login or dashboard.

No deployment was performed while preparing this migration.

## Services and cost tiers

- Cloudflare Workers Free is sufficient for this foundation within its current limits (100,000 requests/day, 10 ms CPU per invocation, and 50 external subrequests per invocation). OAuth token exchange and Firebase calls consume subrequests. See [Workers limits](https://developers.cloudflare.com/workers/platform/limits/).
- Firebase Authentication Anonymous and Email/Password plus Realtime Database can run on Firebase Spark. RTDB Spark includes 1 GB stored and 10 GB/month downloaded at the time of writing. See [Firebase pricing](https://firebase.google.com/pricing/) and [RTDB usage/billing](https://firebase.google.com/docs/database/usage/billing).
- This implementation does not require Cloudflare Durable Objects, D1, or a Firebase Blaze upgrade. Monitor the actual quotas in both consoles; provider limits can change.

## Firebase project

1. Create a Firebase project and register a Web app.
2. In Authentication → Sign-in method, enable **Anonymous** for members and **Email/Password** for operator accounts. Do not enable public account creation for operator accounts.
3. Create a Realtime Database and note its HTTPS database URL and region.
4. Copy the Web app values into `FIREBASE_CONFIG` in `index.html`: `apiKey`, `authDomain`, `databaseURL`, `projectId`, and `appId`. Web config values are public identifiers, not secrets.
5. Publish `firebase-database-rules.json` in Realtime Database → Rules, or use Firebase CLI from the project root:

   ```sh
   firebase login
   firebase use --add
   firebase deploy --only database
   ```

Rules deny all browser writes and all database reads except a signed-in user reading `satelliteAccess/pendingRequests/{theirUid}`. The Worker uses Google OAuth with its service account, which bypasses these rules; the Worker therefore performs all authorization, input validation, and mutation checks itself. Never treat the rules as a substitute for Worker checks.

## Cloudflare Worker configuration

Install the Worker tooling and authenticate to Cloudflare:

```sh
cd worker
npm install
npx wrangler login
```

Set `FIREBASE_PROJECT_ID`, `FIREBASE_DATABASE_URL`, and `FIREBASE_WEB_API_KEY` in `worker/wrangler.toml`. `FIREBASE_WEB_API_KEY` is the Firebase Web API key. Leave `ALLOWED_ORIGIN = ""` exactly as it is until the GitHub Pages origin is known. The Worker rejects browser-origin requests while it is blank, and rejects every origin except the exact configured value. Do not use `*` or guess a hostname. Later, set it to the origin only (scheme + host, no path), then deploy the Worker again.

Create a dedicated Google service account in the same Firebase project as the database. Keep its `project_id` aligned with `FIREBASE_PROJECT_ID`, and verify that `FIREBASE_DATABASE_URL` is the exact database URL for that same project. For IAM, prefer a custom role with the needed `firebasedatabase.instances.get` and `firebasedatabase.instances.update` permissions plus Firebase's required project metadata permissions. `instances.update` grants full read/write access to data in existing RTDB instances; the Worker credential therefore has broad database access regardless of the client rules. Avoid Owner or Editor. The predefined Firebase Realtime Database Admin role is broader still and includes database instance management permissions. See [Realtime Database IAM permissions](https://firebase.google.com/docs/projects/iam/permissions).

Create a JSON key for the dedicated service account. Do not add that JSON to the repository or paste it into `wrangler.toml`. Store the complete JSON document as a Cloudflare secret:

```sh
npx wrangler secret put FIREBASE_SERVICE_ACCOUNT
```

Create an operator Firebase Email/Password user manually in Authentication. Copy its Firebase UID from the console and set the allowlist as a Worker secret (comma-separated UIDs are supported):

```sh
npx wrangler secret put ADMIN_UIDS
```

The server checks both this secret allowlist and the token's `password` provider on each admin request. No browser flag, RTDB profile field, or client-supplied claim grants admin access. `wrangler.toml` declares `FIREBASE_SERVICE_ACCOUNT` and `ADMIN_UIDS` as required secrets.

## Operator CLI

The command-line helper keeps the admin password and ID token in the local process. It signs in through Firebase Auth and calls the protected Worker endpoints. From `worker/`:

```sh
export FIREBASE_WEB_API_KEY='your-public-web-api-key'
node admin-cli.mjs list-invites
node admin-cli.mjs list-requests
node admin-cli.mjs generate 7 1
node admin-cli.mjs approve FIREBASE_UID
node admin-cli.mjs reject FIREBASE_UID
node admin-cli.mjs revoke SHA256_INVITE_ID
```

The password is prompted without echo in a terminal. For a non-interactive shell, `SATELLITE_ADMIN_EMAIL` can supply the email; the password prompt remains interactive. The Worker accepts origin-less requests for this CLI but still requires a verified Firebase ID token and configured admin UID.

## Deploy and smoke check

Only after Firebase, service-account secrets, admin UID, and the exact Pages origin are configured:

```sh
cd worker
npm test
npx wrangler deploy
```

The Worker name and public URL are configured for the existing endpoint `https://satellite-backend.xyzhere244.workers.dev/`. To test locally, use `npm run dev`; browser CORS remains closed until the exact origin is supplied. The browser Worker URL is set in `TRUSTED_BACKEND.workerBaseUrl` in `index.html`.

## Data model and transaction boundary

The Worker uses one bounded RTDB node as an ETag conditional transaction so invite consumption and pending request creation commit together:

```text
satelliteAccess/
  schemaVersion
  inviteCodes/{sha256(code)}
  pendingRequests/{firebaseUid}
  users/{firebaseUid}
  rateLimits/{firebaseUid}/{member|admin}
```

Plain invite codes are returned once by the private CLI and never stored in RTDB. The state is capped (500 invites, 500 requests/users, 2,000 rate-limit records, 350 KB serialized) to keep root transactions bounded. All access mutations contend on one ETag, so this is appropriate only for a small invite-only group; use a transactional datastore or stronger backend design if usage grows. If older Firebase Functions data exists at the legacy root paths (`inviteCodes`, `pendingRequests`, `users`, and `rateLimits`), the first Worker mutation imports those records into `satelliteAccess`. Keep that data intact until the migration has been checked.

## Security and remaining work

- Invite validation, use counting, approval, and role checks run in the Worker; the browser never validates an invite or writes access records.
- Firebase ID tokens are signature/claim checked and checked against Firebase Auth for disabled/revoked status. Service-account credentials stay in Cloudflare secrets. Google service-account OAuth calls bypass RTDB rules, so a Worker vulnerability has privileged impact.
- `ALLOWED_ORIGIN` is deliberately unset in this repository. Browser API calls will fail until you set the exact Pages origin. CORS is not authentication.
- `ADMIN_UIDS` is a Worker secret, not a Firebase custom claim. Admin actions are available only through the local CLI in this release. Protect the operator account and machine.
- Rate limits are per Firebase UID. Anonymous identities can be recreated; add Firebase App Check or other abuse controls before opening access broadly.
- Chat is still static demo content. There is no real messaging, online presence, user kick, end-to-end encryption, or public admin dashboard.
- The Worker implementation and rules have not been deployed to your Cloudflare/Firebase projects. Local tests do not prove deployed policy, service-account permissions, provider quotas, or live CORS behavior.

## Tests

```sh
cd worker
npm test
```

The tests cover endpoint authorization/CORS, invite validation, approval rules, and concurrent ETag transaction behavior using local mocks. They do not contact Firebase or Cloudflare.

References: [Firebase ID token verification](https://firebase.google.com/docs/auth/admin/verify-id-tokens), [Realtime Database REST OAuth](https://firebase.google.com/docs/database/rest/auth), [Realtime Database REST ETags](https://firebase.google.com/docs/database/rest/save-data), [Cloudflare Worker secrets](https://developers.cloudflare.com/workers/configuration/secrets/), [Wrangler configuration](https://developers.cloudflare.com/workers/wrangler/configuration/).
