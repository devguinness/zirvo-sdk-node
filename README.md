# zirvo-sdk — Zirvo for Node.js / TypeScript

```sh
npm install zirvo-sdk
```

```js
const { Zirvo } = require("zirvo-sdk");
const zirvo = new Zirvo({ appName: "my-app", framework: "express" });
await zirvo.start(); // enrolls with ZIRVO_ENROLL_TOKEN; persist the credential via onCredential
app.use(zirvo.middleware());
zirvo.loginFailed({ username, ip: req.ip });
```

Next.js: `export const GET = zirvo.wrap(handler)`. ESM works too:
`import { Zirvo } from "zirvo-sdk"`.

Set `ZIRVO_ENROLL_TOKEN` in the environment (from the Zirvo dashboard)
before starting. Without a token or a saved credential the SDK is a
complete no-op. Docs: https://docs.zirvo.app

## What it does

- Presence/heartbeat with app identity (language, framework, runtime).
- Dependency inventory (name + version only), matched by Zirvo against
  OSV advisories for this ecosystem.
- Authentication events (failed/successful login, admin actions) and
  application errors with secret redaction; stack traces never leave
  the app, only a hash for grouping.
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
