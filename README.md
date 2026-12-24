# zirvo-sdk — Zirvo for Node.js / TypeScript

## Install

```sh
npm install zirvo-sdk
```

## Configure secrets

Generate the single-use connection token in the Zirvo dashboard. In your
host's secret manager or environment settings — never in code, a repository,
a log, or shell history — configure:

- `ZIRVO_ENROLL_TOKEN`: the token from the dashboard. It expires in
  15 minutes and is consumed by the first enrollment.
- `ZIRVO_STATE_FILE`: an absolute path on a persistent private volume
  outside the repository, for example `/var/lib/my-app/zirvo-state.json`
  (example only — there is no default state path, and if the variable is
  unset nothing is written to disk). The SDK writes the issued credential
  there atomically with mode `0600`, so restarts and credential rotation
  keep working after the token is gone. The directory must be a real
  private directory: the SDK refuses to read or persist the credential if
  it is a symlink or world-writable.

For local development, put the same names in a `.env` file ignored by Git
and load it — Node does not read `.env` by itself. Run
`node --env-file=.env your-app.js` or use dotenv; without a loader the
variables never reach the process and the SDK stays a no-op. If your platform has no persistent volume, do not point
`ZIRVO_STATE_FILE` at ephemeral storage: inject `ZIRVO_CREDENTIAL` and
`ZIRVO_AGENT_ID` from your secret manager and use `onCredential` to update
that secret manager whenever enrollment or rotation issues a credential:

```js
// Replace the body with your secret manager's real write call
// (your cloud/host provider client). It must store both values
// under these names so the next boot injects them as the
// ZIRVO_CREDENTIAL / ZIRVO_AGENT_ID environment variables.
// Never log the values and never commit them.
async function saveZirvoCredential(credential, agentId) {
  await yourSecretManager.set("ZIRVO_CREDENTIAL", credential);
  await yourSecretManager.set("ZIRVO_AGENT_ID", agentId);
}

const zirvo = new Zirvo({
  appName: "my-app",
  framework: "express",
  onCredential: saveZirvoCredential,
});
```

After the first successful signal in the dashboard, remove
`ZIRVO_ENROLL_TOKEN` from the host configuration. Keep the state file or
the persisted credential. If that state is lost, generate a new connection
token in the dashboard and enroll again.

With multiple instances, enroll once before scaling, give each instance its
own agent/state file, or use the secret-manager path. A shared state file
must be on a filesystem with reliable locking and a single writer.

## Use

CommonJS, added to your existing Express app (`app` below is the Express
app you already have; the SDK does not create one), with the middleware
registered before your routes:

```js
const { Zirvo } = require("zirvo-sdk");

const zirvo = new Zirvo({ appName: "my-app", framework: "express" });
// `app` is your existing Express app; register this before your routes.
app.use(zirvo.middleware());

// Register your routes after the middleware.

void zirvo.start();
```

ESM:

```js
import { Zirvo } from "zirvo-sdk";

const zirvo = new Zirvo({ appName: "my-app", framework: "express" });
// `app` is your existing Express app; register this before your routes.
app.use(zirvo.middleware());

// Register your routes after the middleware.

void zirvo.start();
```

`start()` does not need to block application boot: enrollment and the first
heartbeat run in the background, and failures are isolated from your app.
Call `await zirvo.stop()` from your existing graceful-shutdown handler.

Next.js route handlers can use `export const GET = zirvo.wrap(handler)`.
Report authentication events from your login code, for example
`zirvo.loginFailed({ username, ip: req.ip })`.

Application errors are captured automatically once `start()` runs with
a token or credential: uncaught exceptions, unhandled rejections and
5xx responses passing through `middleware()` or `wrap()`. Only the
redacted error type/message, a stack hash and — for 5xx — the status
code are sent; never the URL, headers or body. Your process behavior
does not change: with no crash handler of your own the process still
prints the error and exits 1, and your own handlers keep full control.
Bursts are bounded so an error loop cannot flood. To opt out, pass
`autoCaptureErrors: false` or set `ZIRVO_DISABLE_ERROR_CAPTURE=1`;
manual `zirvo.captureError(error)` keeps working either way.

Without a token, a saved credential, or a state file, the SDK is a complete
no-op: your app runs normally, nothing is sent, and it logs a warning
saying so. To check the first signal, open **Agents** in the dashboard
after deploying — the app should appear within 5 minutes. If it does not,
first verify the environment names actually reached the process (check the
names are set, never print the values). Docs: https://docs.zirvo.app

## Lifecycle notices (error groups, changes, jobs, sales)

Four metadata-only notices feed Zirvo's protections. They reuse the same
queue as every other event, are burst-capped per type, and are a total
no-op without a token or credential. Raw messages, stacks, payloads,
amounts and secrets never leave your app: references are hashed locally
and every field is allowlisted and capped before sending. Each capability
can be opted out individually (`errorGroups`, `changeMarkers`, `jobRuns`,
`saleEvents` options, or the matching `ZIRVO_DISABLE_*` environment
variable set to `1`).

```js
// Error groups: aggregated locally over a 60-second window with a
// count. Only a fingerprint hash, the capped error type, the route
// template (concrete ids and query strings are stripped), the status
// class and your release label are sent — never the message or stack.
try {
  await chargeCustomer(order);
} catch (error) {
  zirvo.errorGroup(error, { routeTemplate: "/checkout/:id", status: 503 });
  throw error;
}

// Change markers: call once at boot after a deploy, or when a config
// or feature flag flips. Commit is a short hash; no actor is sent.
zirvo.changeMarker({ kind: "deploy", version: "2.3.4", commit: "abcdef123456" });

// Jobs: wrapJob emits started, then succeeded/failed with duration.
// Your function always runs exactly as given, concurrent runs of the
// same job never block each other, and the original result or
// exception passes through untouched. expectedIntervalS declares the
// cadence so a job that stops running is noticed.
await zirvo.wrapJob("nightly-report", () => buildNightlyReport(), {
  expectedIntervalS: 86400,
});
// Or ping phases yourself: zirvo.jobPing({ jobName: "nightly-report",
//   phase: "started", expectedIntervalS: 86400 });

// Sale lifecycle: stage and method only. No amounts, no card data, no
// payload; the order reference is hashed before sending.
zirvo.saleEvent({ stage: "checkout_started", method: "pix", orderRef: order.id });
zirvo.saleEvent({ stage: "payment_failed", method: "card", errorCode: "card_declined" });
```

Call `await zirvo.flush()` from your graceful-shutdown handler (or rely on
`stop()`) to send aggregated error groups immediately instead of waiting
for the window.

## What it does

- Presence/heartbeat with app identity (language, framework, runtime).
- Dependency inventory (name + version only), matched by Zirvo against
  OSV advisories for this ecosystem.
- Authentication events (failed/successful login, admin actions) and
  application errors (automatic uncaught/rejection/5xx capture plus
  manual `captureError`) with secret redaction; stack traces never
  leave the app, only a hash for grouping.
- Lifecycle notices with closed, metadata-only schemas: aggregated
  error groups (`errorGroup`), change markers (`changeMarker`), job
  runs (`jobPing`/`wrapJob`) and sale lifecycle events (`saleEvent`),
  each with its own opt-out.
- Configuration posture: debug on, weak/missing secret (boolean only,
  the value never leaves the app), wildcard CORS, missing security
  headers.
- Opt-in protective actions from a closed catalog (block IP/user with
  TTL, revoke sessions via your callback, feature kill switch), born
  alert-only, Ed25519-signed commands, anti-lockout for allowlisted
  IPs and owner accounts, break-glass with `ZIRVO_DISABLE_BLOCKS=1`.

## What it never does

It never throws into your app, never blocks a request on the network,
and never collects passwords, cookies, tokens, request bodies or user
content. If Zirvo is unreachable, events queue locally with backoff
and your app runs exactly as before.
