// Smoke and persistence tests: local HTTP only, no real token.
"use strict";
const assert = require("node:assert");
const { spawn } = require("node:child_process");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { Zirvo, SDK_VERSION, redact } = require("../src/index.js");

async function withServer(handler, run) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try { return await run(`http://127.0.0.1:${server.address().port}`); }
  finally { await new Promise((resolve) => server.close(resolve)); }
}
function json(res, body) {
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

(async () => {
  assert.strictEqual(SDK_VERSION, "1.0.3");
  delete process.env.ZIRVO_ENROLL_TOKEN;
  delete process.env.ZIRVO_CREDENTIAL;
  delete process.env.ZIRVO_AGENT_ID;
  delete process.env.ZIRVO_STATE_FILE;
  delete process.env.ZIRVO_ENDPOINT;
  delete process.env.ZIRVO_COMMAND_PUBLIC_KEY;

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
  assert.strictEqual(await new Zirvo(null).start(), false);
  assert.ok(!redact("password=hunter2").includes("hunter2"));
  await zirvo.stop();

  // Credentials are never sent to a plaintext non-local endpoint.
  let plaintextCalls = 0;
  const originalFetch = global.fetch;
  global.fetch = async () => { plaintextCalls += 1; throw new Error("must not be called"); };
  try {
    assert.strictEqual(await new Zirvo({ token: "x", endpoint: "http://example.com" }).start(), false);
    assert.strictEqual(plaintextCalls, 0);
  } finally { global.fetch = originalFetch; }

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "zirvo-sdk-test-"));
  const stateFile = path.join(dir, "private", "state.json");
  let enrolls = 0;
  let heartbeats = 0;
  await withServer((req, response) => {
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      if (req.url === "/agents/enroll") {
        enrolls += 1;
        assert.strictEqual(JSON.parse(body).token, "single-use-token");
        json(response, { credential: "credential-1", agent_id: "agent-1" });
      } else if (req.url === "/agents/sdk/heartbeat") {
        heartbeats += 1;
        assert.ok(["Bearer credential-1", "Bearer credential-2"].includes(req.headers.authorization));
        json(response, heartbeats === 1 ? { credential: "credential-2" } : {});
      } else if (req.url === "/agents/sdk/events") {
        json(response, {});
      } else {
        response.writeHead(404); response.end();
      }
    });
  }, async (endpoint) => {
    const callbackValues = [];
    const first = new Zirvo({
      token: "single-use-token", endpoint, stateFile,
      onCredential: async (credential, agentId) => {
        await new Promise((resolve) => setTimeout(resolve, 10));
        callbackValues.push([credential, agentId]);
      },
    });
    const [a, b] = await Promise.all([first.start(), first.start()]);
    assert.strictEqual(a, true);
    assert.strictEqual(b, true);
    assert.strictEqual(enrolls, 1, "concurrent starts enroll once");
    assert.strictEqual(first.token, null, "spent token is not retained");
    assert.deepStrictEqual(callbackValues, [
      ["credential-1", "agent-1"],
      ["credential-2", "agent-1"],
    ], "async onCredential is awaited for enroll and rotation");
    const saved = JSON.parse(fs.readFileSync(stateFile, "utf8"));
    assert.strictEqual(saved.credential, "credential-2");
    assert.strictEqual(saved.agentId, "agent-1");
    if (process.platform !== "win32") {
      assert.strictEqual(fs.statSync(stateFile).mode & 0o777, 0o600);
    }
    await first.stop();

    // Restart with no token: state file reconnects without re-enrolling.
    const restarted = new Zirvo({ endpoint, stateFile });
    assert.strictEqual(await restarted.start(), true);
    assert.strictEqual(enrolls, 1);
    await restarted.stop();

    // A stale ZIRVO_CREDENTIAL env value never shadows the fresher
    // credential persisted in the state file after rotation.
    process.env.ZIRVO_CREDENTIAL = "stale-env-credential";
    try {
      const staleEnv = new Zirvo({ endpoint, stateFile });
      assert.strictEqual(await staleEnv.start(), true);
      assert.strictEqual(staleEnv.credential, saved.credential);
      assert.strictEqual(enrolls, 1);
      await staleEnv.stop();
    } finally {
      delete process.env.ZIRVO_CREDENTIAL;
    }
  });

  // Persistence failure and callback failure never break the app.
  await withServer((req, response) => {
    if (req.url === "/agents/enroll") json(response, { credential: "credential-x", agent_id: "agent-x" });
    else json(response, {});
  }, async (endpoint) => {
    const blockedDir = path.join(dir, "not-a-directory");
    fs.writeFileSync(blockedDir, "x");
    const failing = new Zirvo({
      token: "single-use-token", endpoint,
      stateFile: path.join(blockedDir, "state.json"),
      onCredential: async () => { throw new Error("secret manager unavailable"); },
    });
    assert.strictEqual(await failing.start(), true);
    await failing.stop();
  });

  // A relative state path is ignored instead of writing into the repo.
  const relative = new Zirvo({ stateFile: ".zirvo-state.json" });
  assert.strictEqual(relative._statePath(), null);

  // Unreachable backend with a token: start resolves false, no throw.
  const offline = new Zirvo({ token: "x", endpoint: "http://127.0.0.1:9" });
  assert.strictEqual(await offline.start(), false);
  await offline.stop();
  // 1. Wrong-typed options never throw; safe defaults win.
  const warnings = [];
  const originalWarn = console.warn;
  console.warn = (...args) => warnings.push(args.join(" "));
  let mistyped;
  try {
    mistyped = new Zirvo({
      endpoint: 123, token: {}, credential: [], agentId: 42,
      commandPublicKey: 9, appName: Symbol("x"), framework: null,
      environment: {}, appVersion: [], secret: 123, corsWildcard: "yes",
      securityHeaders: "x-content-type-options", allowlistIps: "1.2.3.4",
      ownerUserIds: "me", onCredential: "save", onRevokeSessions: 1,
      onKillSwitch: {}, stateFile: 123,
    });
    assert.strictEqual(await mistyped.start(), false);
  } finally { console.warn = originalWarn; }
  assert.ok(mistyped.endpoint.startsWith("https://"));
  assert.strictEqual(mistyped.token, null);
  assert.strictEqual(mistyped.credential, null);
  assert.strictEqual(mistyped.agentId, null);
  assert.strictEqual(mistyped.appName, "node-app");
  assert.strictEqual(mistyped.framework, "node");
  assert.strictEqual(mistyped.stateFile, null);
  assert.strictEqual(mistyped.onCredential, null);
  assert.strictEqual(mistyped.onRevokeSessions, null);
  assert.strictEqual(mistyped.onKillSwitch, null);
  assert.strictEqual(mistyped.securityHeaders, null);
  assert.strictEqual(mistyped.allowlistIps.size, 0);
  assert.strictEqual(mistyped.ownerUserIds.size, 0);
  assert.strictEqual(mistyped.corsWildcard, false);
  assert.ok(warnings.some((w) => w.includes("no-op")), "unconfigured SDK warns instead of staying silent");
  for (const bad of ["x", 42, true, []]) assert.strictEqual(await new Zirvo(bad).start(), false);
  const throwing = {};
  Object.defineProperty(throwing, "endpoint", { get() { throw new Error("boom"); } });
  assert.strictEqual(await new Zirvo(throwing).start(), false);

  // 2. Symlinked or world-writable state directory: no read, no write.
  if (process.platform !== "win32") {
    const realDir = path.join(dir, "real-private");
    fs.mkdirSync(realDir, { mode: 0o700 });
    const realState = path.join(realDir, "state.json");
    fs.writeFileSync(realState, JSON.stringify({ version: 1, agentId: "a", credential: "planted" }), { mode: 0o600 });
    const linkDir = path.join(dir, "link-private");
    fs.symlinkSync(realDir, linkDir);
    const viaLink = new Zirvo({ stateFile: path.join(linkDir, "state.json") });
    viaLink.credential = "mine";
    assert.strictEqual(viaLink._readState(), null, "symlinked state dir is not read");
    assert.strictEqual(viaLink._writeStateLocked(), false, "symlinked state dir is not written");
    assert.strictEqual(JSON.parse(fs.readFileSync(realState, "utf8")).credential, "planted");

    const openDir = path.join(dir, "world-writable");
    fs.mkdirSync(openDir, { mode: 0o777 });
    fs.chmodSync(openDir, 0o777);
    const openState = path.join(openDir, "state.json");
    fs.writeFileSync(openState, JSON.stringify({ version: 1, agentId: "a", credential: "planted" }), { mode: 0o600 });
    const viaOpen = new Zirvo({ stateFile: openState });
    viaOpen.credential = "mine";
    assert.strictEqual(viaOpen._readState(), null, "world-writable state dir is not read");
    assert.strictEqual(viaOpen._writeStateLocked(), false, "world-writable state dir is not written");
    assert.strictEqual(JSON.parse(fs.readFileSync(openState, "utf8")).credential, "planted");
  }

  // 3. Rotation under lock contention: memory only, persisted next heartbeat.
  const lockDir = path.join(dir, "lock-private");
  fs.mkdirSync(lockDir, { mode: 0o700 });
  const lockState = path.join(lockDir, "state.json");
  fs.writeFileSync(lockState, JSON.stringify({ version: 1, agentId: "agent-1", credential: "credential-1" }), { mode: 0o600 });
  fs.writeFileSync(`${lockState}.lock`, "999999\n" + Date.now() + "\n", { mode: 0o600 });
  let rotationHeartbeats = 0;
  await withServer((req, response) => {
    if (req.url === "/agents/sdk/heartbeat") {
      rotationHeartbeats += 1;
      json(response, rotationHeartbeats === 1 ? { credential: "credential-2" } : {});
    } else json(response, {});
  }, async (endpoint) => {
    const persisted = [];
    const rotating = new Zirvo({
      endpoint, stateFile: lockState,
      onCredential: async (credential) => { persisted.push(credential); },
    });
    rotating._lockTimeoutMs = 300;
    assert.strictEqual(await rotating.start(), true);
    assert.strictEqual(rotating.credential, "credential-2", "rotated credential adopted in memory");
    assert.strictEqual(JSON.parse(fs.readFileSync(lockState, "utf8")).credential, "credential-1",
      "nothing persisted without the lock");
    assert.deepStrictEqual(persisted, [], "onCredential not called without the lock");
    fs.unlinkSync(`${lockState}.lock`);
    await rotating.heartbeat();
    assert.strictEqual(JSON.parse(fs.readFileSync(lockState, "utf8")).credential, "credential-2",
      "pending rotation persisted on the next heartbeat");
    assert.deepStrictEqual(persisted, ["credential-2"]);
    await rotating.stop();
  });

  // 4. 401 with a fresher credential in the state file: adopt + retry once.
  const authDir = path.join(dir, "auth-private");
  fs.mkdirSync(authDir, { mode: 0o700 });
  const authState = path.join(authDir, "state.json");
  fs.writeFileSync(authState, JSON.stringify({ version: 1, agentId: "agent-1", credential: "credential-new" }), { mode: 0o600 });
  const seenAuth = [];
  await withServer((req, response) => {
    seenAuth.push(req.headers.authorization);
    if (req.headers.authorization === "Bearer credential-new") json(response, {});
    else { response.writeHead(401); response.end(); }
  }, async (endpoint) => {
    const stale = new Zirvo({ endpoint, stateFile: authState, credential: "credential-old" });
    assert.strictEqual(await stale.start(), true, "401 adopts the rotated state credential");
    assert.strictEqual(stale.credential, "credential-new");
    assert.strictEqual(stale.stopped, false);
    assert.deepStrictEqual(seenAuth, ["Bearer credential-old", "Bearer credential-new"]);
    await stale.stop();

    // Same credential rejected: stop, no retry loop.
    seenAuth.length = 0;
    const deadState = path.join(authDir, "dead.json");
    fs.writeFileSync(deadState, JSON.stringify({ version: 1, agentId: "agent-1", credential: "credential-old" }), { mode: 0o600 });
    const dead = new Zirvo({ endpoint, stateFile: deadState, credential: "credential-old" });
    await dead.heartbeat();
    assert.strictEqual(dead.stopped, true, "rejected current credential stops the SDK");
    assert.deepStrictEqual(seenAuth, ["Bearer credential-old"], "no retry with the same credential");
    await dead.stop();
  });

  // 5. Automatic error capture (1.0.3): uncaught/rejection/5xx.
  let checks = 0;
  const check = (cond, msg) => { assert.ok(cond, msg); checks += 1; };
  const listenerCounts = () => [
    process.listenerCount("uncaughtException"),
    process.listenerCount("unhandledRejection"),
  ];

  // No token/credential: no handlers installed, complete no-op.
  const beforeNoToken = listenerCounts();
  const unconfigured = new Zirvo({ appName: "smoke" });
  assert.strictEqual(await unconfigured.start(), false);
  check(JSON.stringify(listenerCounts()) === JSON.stringify(beforeNoToken),
    "no token installs no process handlers");
  const unconfiguredMw = unconfigured.middleware();
  const resNoToken = new EventEmitter(); resNoToken.statusCode = 503; resNoToken.end = () => {};
  unconfiguredMw({ headers: {}, socket: {} }, resNoToken, () => {});
  resNoToken.emit("finish");
  check(unconfigured.queue.length === 0, "no token: 5xx captures nothing");
  await unconfigured.stop();

  // Opt-out by option and by env: no handlers; manual capture works.
  const beforeOptOut = listenerCounts();
  const optedOut = new Zirvo({
    credential: "fake-credential", endpoint: "http://127.0.0.1:9", autoCaptureErrors: false,
  });
  assert.strictEqual(await optedOut.start(), true);
  check(JSON.stringify(listenerCounts()) === JSON.stringify(beforeOptOut),
    "autoCaptureErrors:false installs no process handlers");
  optedOut.captureError(new Error("manual still works"));
  check(optedOut.queue.some((e) => e.type === "app_error"), "manual captureError works when opted out");
  await optedOut.stop();
  process.env.ZIRVO_DISABLE_ERROR_CAPTURE = "1";
  try {
    check(new Zirvo({ credential: "x" }).autoCaptureErrors === false, "env opt-out honored");
  } finally { delete process.env.ZIRVO_DISABLE_ERROR_CAPTURE; }

  // Middleware: 5xx captured (status only), 4xx/2xx not, no payload.
  const mwSdk = new Zirvo({ credential: "fake-credential", endpoint: "http://127.0.0.1:9" });
  const mwCapture = mwSdk.middleware();
  const runMw = (status) => {
    const res = new EventEmitter(); res.statusCode = status; res.end = () => {};
    mwCapture({
      headers: { authorization: "Bearer mwsecret" }, socket: {},
      url: "/checkout?token=mwsecret", body: { password: "mwsecret" },
    }, res, () => {});
    res.emit("finish");
    res.emit("finish"); // duplicate finish must not double-capture
  };
  runMw(503); runMw(500); runMw(404); runMw(200);
  const mwErrors = mwSdk.queue.filter((e) => e.type === "app_error");
  check(mwErrors.length === 2, "middleware captures 5xx only, once per response");
  check(mwErrors.every((e) => e.data.error_type === "HttpServerError"), "5xx error_type");
  check(mwErrors.some((e) => e.data.message === "HTTP 503 response"), "5xx message is status only");
  check(!JSON.stringify(mwSdk.queue).includes("mwsecret"), "5xx event carries no header/body/url secret");
  await mwSdk.stop();

  // wrap(): 5xx result captured, 2xx not, throw captured and rethrown.
  const wrapSdk = new Zirvo({ credential: "fake-credential", endpoint: "http://127.0.0.1:9" });
  const okHandler = wrapSdk.wrap(async () => new Response("ok", { status: 200 }));
  const badHandler = wrapSdk.wrap(async () => new Response("bad", { status: 502 }));
  await okHandler({ headers: new Headers() });
  await badHandler({ headers: new Headers() });
  const throwHandler = wrapSdk.wrap(async () => { throw new Error("wrap boom"); });
  await assert.rejects(() => throwHandler({ headers: new Headers() }), /wrap boom/);
  checks += 1;
  check(wrapSdk.queue.filter((e) => e.type === "app_error").length === 2,
    "wrap captures 5xx result and thrown error, not 2xx");
  await wrapSdk.stop();

  // Masking: secrets in the message never reach the queue.
  const maskSdk = new Zirvo({ credential: "fake-credential", endpoint: "http://127.0.0.1:9" });
  maskSdk.captureError(new Error(
    "fail password=hunter2 Bearer abc.def.ghi token: xyzsecret "
    + "https://user:urlsecret@db.internal/x mail a@b.com "
    + "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart",
  ));
  const masked = JSON.stringify(maskSdk.queue);
  for (const secret of ["hunter2", "abc.def.ghi", "xyzsecret", "urlsecret", "a@b.com", "eyJhbGciOiJIUzI1NiJ9"]) {
    check(!masked.includes(secret), `message masks ${secret}`);
  }
  check(maskSdk.queue[0].data.message.length <= 256, "message capped at 256 chars");
  check(!("stack" in maskSdk.queue[0].data), "stack never sent, only its hash");
  await maskSdk.stop();

  // Burst bounds: identical errors and total errors are capped.
  const burstSdk = new Zirvo({ credential: "fake-credential", endpoint: "http://127.0.0.1:9" });
  for (let i = 0; i < 100; i += 1) burstSdk.captureError(new Error("same loop error"));
  check(burstSdk.queue.filter((e) => e.type === "app_error").length === 5,
    "identical error burst capped at 5/minute");
  await burstSdk.stop();
  const floodSdk = new Zirvo({ credential: "fake-credential", endpoint: "http://127.0.0.1:9" });
  for (let i = 0; i < 100; i += 1) {
    const err = new Error(`distinct ${i}`); err.stack = `stack-${i}`;
    floodSdk.captureError(err);
  }
  check(floodSdk.queue.filter((e) => e.type === "app_error").length === 30,
    "total error burst capped at 30/minute");
  await floodSdk.stop();

  // Child processes: crash behavior preserved, event delivered.
  const received = [];
  await withServer((req, response) => {
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      if (req.url === "/agents/sdk/events") {
        for (const event of JSON.parse(body).events) received.push(event);
      }
      json(response, {});
    });
  }, async (endpoint) => {
    const childScript = path.join(dir, "child.js");
    fs.writeFileSync(childScript, `
      const { Zirvo } = require(${JSON.stringify(path.join(__dirname, "..", "src", "index.js"))});
      const zirvo = new Zirvo({ endpoint: process.argv[2] });
      const mode = process.argv[3];
      zirvo.start().then(() => {
        if (mode === "uncaught") {
          setTimeout(() => { throw new Error("child uncaught token=childsecret"); }, 10);
        } else if (mode === "rejection") {
          Promise.reject(new Error("child rejection password=childsecret"));
        } else if (mode === "client-handler") {
          process.on("uncaughtException", () => {
            console.log("client handler ran");
            setTimeout(() => process.exit(42), 1300);
          });
          setTimeout(() => { throw new Error("child handled token=childsecret"); }, 10);
        }
      });
    `);
    const runChild = (mode) => new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [childScript, endpoint, mode], {
        env: { ...process.env, ZIRVO_CREDENTIAL: "fake-credential" },
      });
      let stdout = ""; let stderr = "";
      child.stdout.on("data", (d) => { stdout += d; });
      child.stderr.on("data", (d) => { stderr += d; });
      child.on("error", reject);
      child.on("close", (code) => resolve({ code, stdout, stderr }));
    });

    let result = await runChild("uncaught");
    check(result.code === 1, "uncaught: process still exits 1");
    check(result.stderr.includes("child uncaught"), "uncaught: stack still printed");
    result = await runChild("rejection");
    check(result.code === 1, "unhandled rejection: process still exits 1");
    check(result.stderr.includes("child rejection"), "rejection: error still printed");
    result = await runChild("client-handler");
    check(result.code === 42, "client handler keeps control of exit");
    check(result.stdout.includes("client handler ran"), "client handler still runs");

    const childErrors = received.filter((e) => e.type === "app_error");
    check(childErrors.length === 3, "all three child errors delivered as app_error");
    check(!JSON.stringify(received).includes("childsecret"), "child error secrets masked");
    check(childErrors.every((e) => e.data.stack_hash && e.data.stack_hash.length === 64),
      "child errors carry stack hash only");
  });
  console.log(`auto-capture checks: ${checks}`);

  fs.rmSync(dir, { recursive: true, force: true });
  console.log("node smoke ok");
})().catch((e) => { console.error(e); process.exit(1); });
