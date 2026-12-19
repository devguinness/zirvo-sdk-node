// Smoke test: no network, no token. Run with `npm test`.
"use strict";
const assert = require("node:assert");
const { Zirvo, SDK_VERSION, redact } = require("../src/index.js");

(async () => {
  assert.strictEqual(SDK_VERSION, "1.0.1");
  delete process.env.ZIRVO_ENROLL_TOKEN;
  delete process.env.ZIRVO_CREDENTIAL;

  // No token: complete no-op, start resolves false, nothing throws.
  const zirvo = new Zirvo({ appName: "smoke", framework: "express" });
  assert.strictEqual(await zirvo.start(), false);
  zirvo.loginFailed({ username: "a", ip: "1.2.3.4" });
  zirvo.captureError(new Error("boom token=abc123"));
  assert.strictEqual(zirvo.isBlocked({ ip: "1.2.3.4" }), false);

  // Middleware passes through, then blocks a listed IP with 403.
  const mw = zirvo.middleware();
  let next = false;
  mw({ headers: {}, socket: { remoteAddress: "5.6.7.8" } }, {}, () => { next = true; });
  assert.strictEqual(next, true);
  zirvo.blockedIps.set("5.6.7.8", Date.now() + 60000);
  const res = { statusCode: 0, end() {} };
  mw({ headers: {}, socket: { remoteAddress: "5.6.7.8" } }, res, () => { throw new Error("must not pass"); });
  assert.strictEqual(res.statusCode, 403);

  // Bad input never throws into the host app.
  assert.strictEqual(await new Zirvo(null).start(), false);
  assert.ok(!redact("password=hunter2").includes("hunter2"));

  // Unreachable backend with a token: start resolves false, no throw.
  const offline = new Zirvo({ token: "x", endpoint: "http://127.0.0.1:9" });
  assert.strictEqual(await offline.start(), false);
  offline.stop();
  zirvo.stop();
  console.log("node smoke ok");
})().catch((e) => { console.error(e); process.exit(1); });
