// Onda 4 notices: exact closed schemas, caps, masking, opt-out,
// no-token no-op, wrapJob passthrough. Local queue inspection only.
"use strict";
const assert = require("node:assert");
const { Zirvo, SDK_VERSION } = require("../src/index.js");

let checks = 0;
const check = (cond, msg) => { assert.ok(cond, msg); checks += 1; };
const CANARY = "CANARY-SECRET-9f8e7d6c5b";
for (const name of ["ZIRVO_ENROLL_TOKEN", "ZIRVO_CREDENTIAL", "ZIRVO_AGENT_ID",
  "ZIRVO_STATE_FILE", "ZIRVO_ENDPOINT"]) delete process.env[name];

const configured = (options = {}) => new Zirvo({
  credential: "fake-credential", endpoint: "http://127.0.0.1:9",
  environment: "production", appVersion: "2.3.4", ...options,
});
const keys = (obj) => Object.keys(obj).sort().join(",");

(async () => {
  check(SDK_VERSION === "1.1.0", "version bumped to 1.1.0");

  // --- error_group: aggregation, exact schema, masking -----------
  const eg = configured();
  const err = new TypeError(`boom password=${CANARY} for user@example.com`);
  for (let i = 0; i < 3; i += 1) {
    eg.errorGroup(err, {
      routeTemplate: "/users/12345/orders/9f2c8a1b4d5e6f708192a3b4?token=" + CANARY,
      status: 503, message: CANARY, stack: CANARY, payload: { secret: CANARY },
    });
  }
  eg.errorGroup(new RangeError("other " + CANARY), { route: "/health", statusClass: "5xx" });
  check(eg.queue.length === 0, "error groups aggregate in window before sending");
  eg._drainErrorGroups();
  const groups = eg.queue.filter((e) => e.type === "error_group");
  check(groups.length === 2, "identical errors aggregate into one group");
  const main = groups.find((g) => g.data.error_type === "TypeError");
  check(main.data.count === 3, "aggregated count");
  check(keys(main.data) === "count,error_type,fingerprint,release,route_template,status_class",
    "error_group exact schema keys");
  check(/^[0-9a-f]{32}$/.test(main.data.fingerprint), "fingerprint is a hash");
  check(main.data.route_template === "/users/:id/orders/:id",
    "route template strips ids and query");
  check(main.data.status_class === "5xx", "status class only");
  check(main.data.release === "2.3.4", "release from appVersion, capped");
  check(!JSON.stringify(eg.queue).includes(CANARY), "error_group canary never queued");
  check(!JSON.stringify(eg.queue).includes("user@example.com"), "no email in error_group");
  check(!("message" in main.data) && !("stack" in main.data), "no message/stack fields");
  // Same error again -> same fingerprint; different route -> different group.
  eg.errorGroup(err, { routeTemplate: "/users/:id/orders/:id", status: 503 });
  eg.errorGroup(err, { routeTemplate: "/admin", status: 503 });
  eg._drainErrorGroups();
  const again = eg.queue.filter((e) => e.type === "error_group").slice(2);
  check(again[0].data.fingerprint === main.data.fingerprint, "fingerprint stable");
  check(again[1].data.fingerprint !== main.data.fingerprint, "route separates groups");
  // Caps / rejection of secret-shaped fields.
  const capped = configured();
  capped.errorGroup(new Error("x"), {
    routeTemplate: "/" + "a/".repeat(200), release: "x".repeat(200),
  });
  capped._drainErrorGroups();
  check(capped.queue[0].data.route_template.length <= 128, "route template capped");
  check(!("release" in capped.queue[0].data) || capped.queue[0].data.release === "2.3.4",
    "overlong release rejected, falls back to configured");
  await eg.stop(); await capped.stop();

  // --- change_marker ----------------------------------------------
  const cm = configured();
  cm.changeMarker({ kind: "deploy", version: "2.3.4", commit: "ABCDEF1234567890abcdef",
    environment: "Production EU", actor: "a@example.com", email: "a@example.com" });
  cm.changeMarker({ kind: "feature_flag", version: "flag-" + CANARY });
  cm.changeMarker({ kind: "bogus", version: "1" });
  cm.changeMarker({ kind: "config", commit: "not-a-hash-" + CANARY });
  const markers = cm.queue.filter((e) => e.type === "change_marker");
  check(markers.length === 3, "invalid kind dropped");
  check(keys(markers[0].data) === "commit,environment,kind,version",
    "change_marker exact schema keys");
  check(markers[0].data.commit === "abcdef123456", "commit short hash only");
  check(markers[0].data.environment === "production-eu", "environment slug capped");
  check(!("version" in markers[1].data), "secret-shaped version rejected");
  check(!("commit" in markers[2].data), "non-hash commit rejected");
  check(!JSON.stringify(cm.queue).includes(CANARY), "change_marker canary never queued");
  check(!JSON.stringify(cm.queue).includes("a@example.com"), "no actor/email sent");
  cm.markChange({ kind: "dependency", version: "lodash@4.17.21" });
  check(cm.queue.at(-1).type === "change_marker", "markChange alias works");
  await cm.stop();

  // --- job_run: ping + wrap ---------------------------------------
  const jobs = configured();
  jobs.jobPing({ jobName: "Nightly Report!", phase: "started", runId: CANARY,
    expectedIntervalS: 999999999, durationMs: 999999999999, payload: CANARY });
  jobs.jobPing("nightly-report", "failed", { runId: "run-1", durationMs: -5 });
  jobs.jobPing({ jobName: "x", phase: "bogus" });
  const pings = jobs.queue.filter((e) => e.type === "job_run");
  check(pings.length === 2, "invalid phase dropped");
  check(keys(pings[0].data) === "duration_ms,expected_interval_s,job_name,phase,run_id",
    "job_run exact schema keys");
  check(pings[0].data.duration_ms === 604800000, "duration capped at 7 days");
  check(pings[0].data.job_name === "nightly-report", "job name slug");
  check(/^[0-9a-f]{32}$/.test(pings[0].data.run_id), "run_id opaque hash");
  check(pings[0].data.expected_interval_s === 31622400, "expected interval capped");
  check(pings[1].data.duration_ms === 0, "duration floored at 0");
  check(!JSON.stringify(jobs.queue).includes(CANARY), "job_run canary never queued");

  const value = await jobs.wrapJob("report", async () => 42, { expectedIntervalS: 3600 });
  check(value === 42, "wrapJob returns original result");
  const wrapped = jobs.queue.filter((e) => e.type === "job_run").slice(2);
  check(wrapped.map((e) => e.data.phase).join(",") === "started,succeeded",
    "wrapJob emits started+succeeded");
  check(wrapped[0].data.run_id === wrapped[1].data.run_id, "wrapJob same run_id");
  check(typeof wrapped[1].data.duration_ms === "number", "wrapJob duration sent");
  check(wrapped[1].data.expected_interval_s === 3600, "wrapJob interval sent");

  const original = new Error("job exploded " + CANARY);
  let caught = null;
  try { await jobs.wrapJob("report", async () => { throw original; }); }
  catch (error) { caught = error; }
  check(caught === original, "wrapJob rethrows the original exception object");
  check(jobs.queue.at(-1).data.phase === "failed", "wrapJob emits failed");
  check(!JSON.stringify(jobs.queue).includes(CANARY), "job failure canary never queued");

  // Double-run: concurrent runs of the same job never block.
  const order = [];
  const slow = jobs.wrapJob("report", async () => {
    await new Promise((r) => setTimeout(r, 60)); order.push("slow"); return "slow";
  });
  const fast = jobs.wrapJob("report", async () => { order.push("fast"); return "fast"; });
  check((await fast) === "fast" && (await slow) === "slow", "double-run completes both");
  check(order.join(",") === "fast,slow", "double-run does not serialize the job");
  const runIds = new Set(jobs.queue.filter((e) => e.type === "job_run"
    && e.data.phase === "started").map((e) => e.data.run_id));
  check(runIds.size >= 4, "each run has its own run_id");
  await jobs.stop();

  // --- sale_event ---------------------------------------------------
  const sales = configured();
  sales.saleEvent({ stage: "checkout_started", method: "pix", orderRef: "order-" + CANARY,
    amount: 9999, cardNumber: "4111111111111111", payload: CANARY });
  sales.saleEvent({ stage: "payment_failed", method: "card", errorCode: "card_declined" });
  sales.saleEvent({ stage: "webhook_failed", method: "other", errorCode: CANARY + " x" });
  sales.saleEvent({ stage: "bogus", method: "pix" });
  sales.saleEvent({ stage: "payment_succeeded", method: "bitcoin" });
  const saleEvents = sales.queue.filter((e) => e.type === "sale_event");
  check(saleEvents.length === 3, "invalid stage/method dropped");
  check(keys(saleEvents[0].data) === "method,order_ref,stage",
    "sale_event exact schema keys");
  check(/^[0-9a-f]{32}$/.test(saleEvents[0].data.order_ref), "order_ref hash only");
  check(saleEvents[1].data.error_code === "card_declined", "error code capped token");
  check(!("error_code" in saleEvents[2].data), "secret-shaped error code rejected");
  const salesJson = JSON.stringify(sales.queue);
  check(!salesJson.includes(CANARY) && !salesJson.includes("4111111111111111")
    && !salesJson.includes("9999"), "no amount/card/canary in sale_event");
  await sales.stop();

  // --- burst cap ----------------------------------------------------
  const burst = configured();
  for (let i = 0; i < 200; i += 1) {
    burst.saleEvent({ stage: "checkout_started", method: "pix" });
  }
  check(burst.queue.filter((e) => e.type === "sale_event").length === 60,
    "sale_event burst capped at 60/minute");
  check(burst.queue.length <= 500, "queue ceiling respected");
  await burst.stop();

  // --- opt-out per capability ---------------------------------------
  const opted = configured({
    errorGroups: false, changeMarkers: false, jobRuns: false, saleEvents: false,
  });
  opted.errorGroup(new Error("x")); opted._drainErrorGroups();
  opted.changeMarker({ kind: "deploy" });
  opted.jobPing({ jobName: "j", phase: "started" });
  opted.saleEvent({ stage: "checkout_started", method: "pix" });
  check(opted.queue.length === 0, "all capabilities opted out: nothing queued");
  check((await opted.wrapJob("j", async () => "ran")) === "ran",
    "wrapJob still runs the function when opted out");
  check(opted.queue.length === 0, "opted-out wrapJob emits nothing");
  await opted.stop();
  const partial = configured({ saleEvents: false });
  partial.saleEvent({ stage: "checkout_started", method: "pix" });
  partial.changeMarker({ kind: "deploy" });
  check(partial.queue.length === 1 && partial.queue[0].type === "change_marker",
    "opting out one capability leaves the others on");
  await partial.stop();
  process.env.ZIRVO_DISABLE_JOB_RUNS = "1";
  try {
    check(configured().jobRuns === false, "env opt-out honored");
  } finally { delete process.env.ZIRVO_DISABLE_JOB_RUNS; }

  // --- no token: total no-op, function still runs -------------------
  const bare = new Zirvo({ appName: "bare" });
  bare.errorGroup(new Error("x " + CANARY)); bare._drainErrorGroups();
  bare.changeMarker({ kind: "deploy" });
  bare.jobPing({ jobName: "j", phase: "started" });
  bare.saleEvent({ stage: "checkout_started", method: "pix" });
  check(bare.queue.length === 0, "no token: notices are a total no-op");
  check((await bare.wrapJob("j", async () => "ran")) === "ran",
    "no token: wrapJob still runs the function");
  check(bare.queue.length === 0, "no token: wrapJob emits nothing");
  await bare.flush();
  await bare.stop();

  // --- flush drains aggregated groups onto the existing rail --------
  const flushed = configured();
  flushed.errorGroup(new Error("flush me"), { status: 500 });
  flushed.changeMarker({ kind: "deploy", version: "1" });
  await flushed.flush(); // offline endpoint: must resolve, keep queue
  check(flushed.queue.some((e) => e.type === "error_group"),
    "flush drains error groups into the queue");
  await flushed.stop();

  console.log(`notices checks: ${checks}`);
  console.log("notices ok");
})().catch((e) => { console.error(e); process.exit(1); });
