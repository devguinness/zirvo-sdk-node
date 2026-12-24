"use strict";
// Zirvo SDK for Node.js. Zero dependencies. Silent-failure by
// design: nothing here throws into the host app, blocks a request
// path, or waits on the network outside its own timers.
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const SDK_VERSION = "1.1.0";
// Production backend origin, the same one the host agent enrolls
// against. Override with ZIRVO_ENDPOINT.
const DEFAULT_ENDPOINT = "https://zirvobackend.squareweb.app";
const WEAK_SECRETS = new Set(["secret","password","changeme","dev","test","123456","letmein","default","your-secret","supersecret"]);

function redact(text) {
  if (typeof text !== "string") return "";
  return text
    .replace(/(authorization|cookie|password|passwd|token|secret|api[_-]?key)["']?\s*[:=]\s*["']?[^\s"',}]+/gi, "$1=[redacted]")
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/g, "Bearer [redacted]")
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/@:]+(?::[^\s/@]*)?@/gi, "$1[redacted]@")
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[jwt]")
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "[aws-key]")
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[email]")
    .slice(0, 256);
}
function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  return "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
}
function optString(value) {
  return typeof value === "string" && value ? value : null;
}
function optCallback(value) {
  return typeof value === "function" ? value : null;
}
function secretPosture(value) {
  if (value === undefined || value === null || value === "") return { missing: true, weak: false };
  const v = String(value);
  return { missing: false, weak: v.length < 16 || WEAK_SECRETS.has(v.toLowerCase()) };
}

// ---- closed notice schemas (Onda 4) -----------------------------
// Every field below is allowlisted, capped and masked locally:
// raw messages, stacks, payloads, amounts and secrets never leave
// the client. Unknown input fields are ignored, never forwarded.
const CHANGE_KINDS = new Set(["deploy", "config", "dependency", "feature_flag"]);
const JOB_PHASES = new Set(["started", "succeeded", "failed"]);
const SALE_STAGES = new Set([
  "checkout_started", "checkout_completed", "checkout_failed",
  "payment_succeeded", "payment_failed", "webhook_received", "webhook_failed",
]);
const SALE_METHODS = new Set(["pix", "card", "boleto", "other"]);
const NOTICE_MAX_PER_MINUTE = 60; // per notice type, per instance
const ERROR_GROUP_WINDOW_MS = 60000;
const ERROR_GROUP_MAX_DISTINCT = 100;
const ERROR_GROUP_MAX_COUNT = 10000;

function hash32(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex").slice(0, 32);
}
// Short identifier-shaped token (error type, version, release,
// error code, environment). Anything secret-shaped (spaces, "=",
// "@", URL punctuation, overlong) is rejected, not forwarded.
function cappedToken(value, max) {
  if (typeof value !== "string" && typeof value !== "number") return null;
  const v = String(value).trim();
  if (!v || v.length > max || !/^[A-Za-z0-9][A-Za-z0-9._+\/-]*$/.test(v)) return null;
  if (/(token|secret|password|passwd|api[_-]?key|authorization|cookie)/i.test(v)) return null;
  return v;
}
function cappedSlug(value, max) {
  if (typeof value !== "string" && typeof value !== "number") return null;
  const v = String(value).toLowerCase().replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "").slice(0, max).replace(/-+$/, "");
  return v || null;
}
// "/users/123/orders/9f2c…?token=x" -> "/users/:id/orders/:id".
// Query, fragment and concrete ids never survive; only the template.
function routeTemplate(value) {
  if (typeof value !== "string" || !value.startsWith("/")) return null;
  const pathOnly = value.split(/[?#]/)[0];
  const segments = pathOnly.split("/").slice(0, 16).map((segment) => {
    if (!segment) return segment;
    if (segment.startsWith(":")) return cappedSlug(segment.slice(1), 32) ? `:${cappedSlug(segment.slice(1), 32)}` : ":id";
    if (/^\d+$/.test(segment) || /^[0-9a-f]{8}-[0-9a-f-]{27,}$/i.test(segment)
        || /^[0-9a-f]{16,}$/i.test(segment) || segment.length > 40
        || /[@=%]/.test(segment)) return ":id";
    return /^[A-Za-z0-9._~-]+$/.test(segment) ? segment : ":id";
  });
  const out = segments.join("/").slice(0, 128);
  return out.startsWith("/") ? out : null;
}
function statusClass(value, status) {
  if (typeof value === "string" && /^[1-5]xx$/.test(value)) return value;
  const code = Number(status);
  return Number.isInteger(code) && code >= 100 && code <= 599
    ? `${Math.floor(code / 100)}xx` : null;
}
function cappedInt(value, min, max) {
  const n = Number(value);
  return Number.isFinite(n) ? Math.min(Math.max(Math.round(n), min), max) : null;
}
// Fingerprint from error type + route + status class + stack frame
// function names only: no message, no file paths, no line content.
function errorFingerprint(errorType, route, klass, error) {
  let frames = "";
  try {
    const stack = error && typeof error.stack === "string" ? error.stack : "";
    frames = stack.split("\n").slice(1, 6).map((line) => {
      const match = line.match(/at\s+(?:async\s+)?([A-Za-z0-9_$<>.[\] ]+?)\s*\(/);
      return match ? match[1].trim().slice(0, 64) : "";
    }).filter(Boolean).join(">");
  } catch {}
  return hash32(`${errorType}|${route || ""}|${klass || ""}|${frames}`);
}

// Burst bounds for app_error: an error loop must not flood the
// queue or the backend. Per instance, per rolling minute.
const ERROR_WINDOW_MS = 60000;
const ERROR_MAX_PER_WINDOW = 30;
const ERROR_MAX_SAME_PER_WINDOW = 5;

// One pair of process handlers per process, however many Zirvo
// instances exist; events go to the first active instance.
const autoCaptureOwners = new Set();
let autoCaptureHandlers = null;
const observedResponses = new WeakSet();

class Zirvo {
  constructor(options = {}) {
    // Never throws: wrong-typed options (and even throwing getters)
    // fall back to safe defaults instead of breaking the host app.
    try { this._init(options); } catch { try { this._init({}); } catch {} }
  }
  _init(options) {
    if (!options || typeof options !== "object" || Array.isArray(options)) options = {};
    this.endpoint = (optString(options.endpoint) || process.env.ZIRVO_ENDPOINT || DEFAULT_ENDPOINT).replace(/\/$/, "");
    this.token = optString(options.token) || process.env.ZIRVO_ENROLL_TOKEN || null;
    this._explicitCredential = !!optString(options.credential);
    this.credential = optString(options.credential) || process.env.ZIRVO_CREDENTIAL || null;
    this.agentId = optString(options.agentId) || process.env.ZIRVO_AGENT_ID || null;
    this.publicKey = optString(options.commandPublicKey) || process.env.ZIRVO_COMMAND_PUBLIC_KEY || null;
    this.appName = optString(options.appName) || "node-app";
    this.framework = optString(options.framework) || "node";
    this.environment = optString(options.environment) || process.env.NODE_ENV || "production";
    this.appVersion = optString(options.appVersion) || "0.0.0";
    this.secret = typeof options.secret === "string" ? options.secret : undefined; // inspected locally only, never sent
    this.corsWildcard = options.corsWildcard === true;
    this.securityHeaders = Array.isArray(options.securityHeaders)
      ? options.securityHeaders.filter((h) => typeof h === "string") : null;
    this.allowlistIps = new Set(Array.isArray(options.allowlistIps)
      ? options.allowlistIps.filter((ip) => typeof ip === "string") : []);
    this.ownerUserIds = new Set((Array.isArray(options.ownerUserIds) ? options.ownerUserIds : [])
      .filter((id) => typeof id === "string" || (typeof id === "number" && Number.isFinite(id))).map(String));
    this.onRevokeSessions = optCallback(options.onRevokeSessions);
    this.onKillSwitch = optCallback(options.onKillSwitch);
    this.onCredential = optCallback(options.onCredential); // may return a Promise; awaited in isolation
    this.stateFile = optString(options.stateFile) || process.env.ZIRVO_STATE_FILE || null;
    this.killSwitches = new Map();
    this.blockedIps = new Map();   // ip -> expiresAt ms
    this.blockedUsers = new Map(); // userId -> expiresAt ms
    this.queue = [];
    this.seenCommands = new Set();
    this.sequence = 0;
    this.policy = { kill_switch: false, modes: {} };
    this.failures = 0;
    this.circuitOpenUntil = 0;
    this.backoffMs = 1000;
    this.stopped = false;
    this._timer = null;
    this._flushTimer = null;
    this._loginFailures = new Map();
    this._warned = new Set();
    this._startPromise = null;
    this._heartbeatPromise = null;
    this._pendingPersist = false; // rotated credential held in memory only, lock was unavailable
    this._pendingBaseCredential = null; // credential the state file held when rotation was deferred
    this._lockTimeoutMs = 10000;
    this.autoCaptureErrors = options.autoCaptureErrors !== false
      && process.env.ZIRVO_DISABLE_ERROR_CAPTURE !== "1";
    // Per-capability opt-out for the Onda 4 notices. Each capability
    // is on by default once configured; disabling one never affects
    // the others, and wrapJob still runs the client's function.
    this.errorGroups = options.errorGroups !== false
      && process.env.ZIRVO_DISABLE_ERROR_GROUPS !== "1";
    this.changeMarkers = options.changeMarkers !== false
      && process.env.ZIRVO_DISABLE_CHANGE_MARKERS !== "1";
    this.jobRuns = options.jobRuns !== false
      && process.env.ZIRVO_DISABLE_JOB_RUNS !== "1";
    this.saleEvents = options.saleEvents !== false
      && process.env.ZIRVO_DISABLE_SALE_EVENTS !== "1";
    this.release = cappedToken(options.release, 64)
      || (this.appVersion !== "0.0.0" ? cappedToken(this.appVersion, 64) : null);
    this._noticeWindows = new Map(); // type -> {start, count}
    this._errorGroups = new Map(); // fingerprint -> aggregated notice
    this._errorGroupTimer = null;
    this._errorGroupWindowMs = ERROR_GROUP_WINDOW_MS;
    this._handlersInstalled = false;
    this._errorWindowStart = 0;
    this._errorWindowCount = 0;
    this._errorSeen = new Map(); // stack_hash -> count in window
  }

  // ---- lifecycle -------------------------------------------------
  _warn(key, message) {
    if (this._warned.has(key)) return;
    this._warned.add(key);
    try { console.warn(`[zirvo-sdk] ${message}`); } catch {}
  }
  _endpointAllowed() {
    try {
      const url = new URL(this.endpoint);
      return url.protocol === "https:" ||
        (url.protocol === "http:" && ["localhost", "127.0.0.1", "::1"].includes(url.hostname));
    } catch { return false; }
  }
  _statePath() {
    if (!this.stateFile) return null;
    const resolved = path.resolve(String(this.stateFile));
    if (!path.isAbsolute(String(this.stateFile))) {
      this._warn("state-relative", "ZIRVO_STATE_FILE must be an absolute path on a persistent private volume outside the repository; ignoring it.");
      return null;
    }
    return resolved;
  }
  // The state directory itself must be trustworthy: a symlinked or
  // world-writable directory lets another local user plant or swap
  // the credential file, so state is neither read nor written there.
  _stateDirSafe(dir) {
    let stat;
    try { stat = fs.lstatSync(dir); } catch { return true; } // not created yet; created 0700 on write
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      this._warn("state-dir-unsafe", "The directory of ZIRVO_STATE_FILE is a symlink or not a directory; refusing to read or persist the credential there. Point it at a real private directory on a persistent volume.");
      return false;
    }
    if (process.platform !== "win32" && (stat.mode & 0o002)) {
      this._warn("state-dir-unsafe", "The directory of ZIRVO_STATE_FILE is world-writable; refusing to read or persist the credential there. Use a private directory (for example mode 0700) on a persistent volume.");
      return false;
    }
    return true;
  }
  _readState() {
    const file = this._statePath();
    if (!file) return null;
    if (!this._stateDirSafe(path.dirname(file))) return null;
    try {
      const stat = fs.lstatSync(file);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 16384) {
        this._warn("state-invalid", "ZIRVO_STATE_FILE is not a regular private state file; ignoring it.");
        return null;
      }
      const data = JSON.parse(fs.readFileSync(file, "utf8"));
      if (!data || data.version !== 1 || typeof data.credential !== "string" || !data.credential) return null;
      try { fs.chmodSync(file, 0o600); } catch {}
      return { credential: data.credential, agentId: typeof data.agentId === "string" ? data.agentId : null };
    } catch { return null; }
  }
  _loadState() {
    const state = this._readState();
    if (!state) return false;
    // A persisted state file holds the freshest credential (it is
    // rewritten on rotation), so it wins over a possibly stale
    // ZIRVO_CREDENTIAL env value. An explicitly passed credential
    // option still wins over both.
    if (!this._explicitCredential) {
      this.credential = state.credential;
      if (state.agentId) this.agentId = state.agentId;
      return true;
    }
    if (this.credential === state.credential && !this.agentId) this.agentId = state.agentId;
    return false;
  }
  async _acquireStateLock() {
    const file = this._statePath();
    if (!file) return () => {};
    const dir = path.dirname(file);
    const lock = `${file}.lock`;
    if (!this._stateDirSafe(dir)) return () => {}; // onCredential may still persist; the file must not
    try { fs.mkdirSync(dir, { recursive: true, mode: 0o700 }); } catch {
      this._warn("state-dir", "Could not create the directory for ZIRVO_STATE_FILE; credential persistence is unavailable.");
      return () => {};
    }
    const deadline = Date.now() + this._lockTimeoutMs;
    while (Date.now() < deadline) {
      try {
        const fd = fs.openSync(lock, "wx", 0o600);
        fs.writeFileSync(fd, `${process.pid}\n${Date.now()}\n`);
        return () => { try { fs.closeSync(fd); } catch {} try { fs.unlinkSync(lock); } catch {} };
      } catch (error) {
        if (!error || error.code !== "EEXIST") break;
        try {
          if (Date.now() - fs.statSync(lock).mtimeMs > 30000) { fs.unlinkSync(lock); continue; }
        } catch { continue; }
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
    }
    this._warn("state-lock", "Timed out waiting for the ZIRVO_STATE_FILE lock; another instance may be enrolling.");
    return null;
  }
  _writeStateLocked() {
    const file = this._statePath();
    if (!file || !this.credential) return false;
    const dir = path.dirname(file);
    const temp = `${file}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
    let fd = null;
    try {
      if (!this._stateDirSafe(dir)) return false;
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      if (!this._stateDirSafe(dir)) return false;
      fd = fs.openSync(temp, "wx", 0o600);
      fs.writeFileSync(fd, JSON.stringify({
        version: 1, agentId: this.agentId, credential: this.credential,
        updatedAt: new Date().toISOString(),
      }) + "\n");
      fs.fsyncSync(fd);
      fs.closeSync(fd); fd = null;
      if (!this._stateDirSafe(dir)) { try { fs.unlinkSync(temp); } catch {} return false; }
      fs.renameSync(temp, file);
      try { fs.chmodSync(file, 0o600); } catch {}
      try {
        const dirFd = fs.openSync(dir, "r");
        try { fs.fsyncSync(dirFd); } finally { fs.closeSync(dirFd); }
      } catch {}
      return true;
    } catch {
      if (fd !== null) { try { fs.closeSync(fd); } catch {} }
      try { fs.unlinkSync(temp); } catch {}
      this._warn("state-write", "Could not persist the Zirvo credential to ZIRVO_STATE_FILE. Check that it is on a writable persistent private volume outside the repository.");
      return false;
    }
  }
  async _persistCredentialLocked() {
    let persisted = false;
    if (this._statePath()) persisted = this._writeStateLocked();
    if (this.onCredential) {
      try {
        await Promise.race([
          Promise.resolve().then(() => this.onCredential(this.credential, this.agentId)),
          new Promise((_, reject) => setTimeout(() => reject(new Error("timeout")), 5000)),
        ]);
        persisted = true;
      } catch {
        this._warn("credential-callback", "onCredential failed or timed out; the credential was not confirmed as persisted.");
      }
    }
    if (!persisted) {
      this._warn("credential-not-persisted", "The enroll token is single-use, but no credential persistence is configured. Set ZIRVO_STATE_FILE to a persistent private volume outside the repository or persist ZIRVO_CREDENTIAL/ZIRVO_AGENT_ID through onCredential in your secret manager.");
    }
    return persisted;
  }
  _configured() { return !!(this.credential || this.token || this.stateFile); }
  _installErrorHandlers() {
    if (!this.autoCaptureErrors || this._handlersInstalled) return;
    this._handlersInstalled = true;
    autoCaptureOwners.add(this);
    if (autoCaptureHandlers) return;
    const owner = () => {
      for (const instance of autoCaptureOwners) {
        if (instance.autoCaptureErrors && !instance.stopped) return instance;
      }
      return null;
    };
    const fatal = (kind, error, handler) => {
      const instance = owner();
      if (instance) instance.captureError(error);
      // The app's own handlers own the outcome: never exit for them.
      if (process.listeners(kind).some((listener) => listener !== handler)) return;
      // Sole handler: Node would have crashed here, so preserve the
      // crash (stack printed, exit 1) after a capped best-effort flush.
      try { console.error(error); } catch {}
      const exit = () => process.exit(1);
      if (instance) {
        Promise.race([
          instance._flush(true).catch(() => {}),
          new Promise((resolve) => setTimeout(resolve, 500)),
        ]).then(exit, exit);
      } else exit();
    };
    const onUncaught = (error) => fatal("uncaughtException", error, onUncaught);
    const onRejection = (error) => fatal("unhandledRejection", error, onRejection);
    autoCaptureHandlers = { onUncaught, onRejection };
    process.on("uncaughtException", onUncaught);
    process.on("unhandledRejection", onRejection);
  }
  _removeErrorHandlers() {
    if (!this._handlersInstalled) return;
    this._handlersInstalled = false;
    autoCaptureOwners.delete(this);
    if (autoCaptureOwners.size === 0 && autoCaptureHandlers) {
      process.removeListener("uncaughtException", autoCaptureHandlers.onUncaught);
      process.removeListener("unhandledRejection", autoCaptureHandlers.onRejection);
      autoCaptureHandlers = null;
    }
  }
  async start() {
    if (this._startPromise) return this._startPromise;
    this._startPromise = (async () => {
      try {
        this.stopped = false;
        if (!this._endpointAllowed()) {
          this._warn("endpoint", "Refusing to send Zirvo credentials to a non-HTTPS endpoint (except localhost).");
          return false;
        }
        if (this._configured()) this._installErrorHandlers();
        this._loadState();
        if (!this.credential && this.token) await this._enroll();
        if (!this.credential && !this.token) {
          this._removeErrorHandlers();
          this._warn("not-configured", "No ZIRVO_ENROLL_TOKEN, saved credential or ZIRVO_STATE_FILE is configured, so the SDK is a no-op and sends nothing. If you put the values in a local .env file, load it (for example node --env-file=.env or dotenv); Node does not read .env by itself.");
          return false;
        }
        if (this.credential) await this.heartbeat();
        if (!this.stopped && !this._timer && (this.credential || this.token)) {
          this._timer = setInterval(() => { this.heartbeat().catch(() => {}); }, 300000);
          this._timer.unref && this._timer.unref();
        }
        return !!this.credential;
      } catch { return false; }
    })();
    try { return await this._startPromise; }
    finally { this._startPromise = null; }
  }
  async stop() {
    this._drainErrorGroups();
    this.stopped = true;
    this._removeErrorHandlers();
    if (this._timer) clearInterval(this._timer);
    if (this._flushTimer) clearTimeout(this._flushTimer);
    if (this._errorGroupTimer) clearTimeout(this._errorGroupTimer);
    this._timer = null; this._flushTimer = null; this._errorGroupTimer = null;
    try { await this._flush(true); } catch {}
  }
  // Send queued notices now (including aggregated error groups).
  // Fire-and-forget safe: resolves even when unconfigured/offline.
  async flush() {
    try {
      this._drainErrorGroups();
      await this._flush(true);
    } catch {}
  }

  async _enroll() {
    if (this.credential || !this.token || this.stopped) return !!this.credential;
    const release = await this._acquireStateLock();
    if (!release) return false;
    try {
      this._loadState();
      if (this.credential) { this.token = null; return true; }
      const res = await this._request("/agents/enroll", {
        token: this.token, hostname: this.appName.slice(0, 128), agent_version: SDK_VERSION,
        os: `node ${process.version}`, arch: this.framework.slice(0, 32), mode: "sdk_node",
      }, false);
      if (res && res.credential) {
        this.credential = res.credential; this.agentId = res.agent_id || null;
        this.token = null; // single-use: never retain or reuse it
        if (res.command_public_key) this.publicKey = res.command_public_key;
        await this._persistCredentialLocked();
        return true;
      }
      return false;
    } finally { release(); }
  }

  async _request(route, body, auth = true, retriedAfter401 = false) {
    if (!this._endpointAllowed()) return null;
    if (Date.now() < this.circuitOpenUntil) return null;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 2000);
    try {
      const res = await fetch(this.endpoint + route, {
        method: "POST", signal: ctrl.signal,
        headers: { "content-type": "application/json", "user-agent": `zirvo-sdk-node/${SDK_VERSION}`, ...(auth && this.credential ? { authorization: `Bearer ${this.credential}` } : {}) },
        body: JSON.stringify(body),
      });
      clearTimeout(timer);
      if (res.status === 401) {
        // Another instance may have rotated the credential into the
        // state file since this process loaded it. Adopt that newer
        // credential and retry once; only stop when the credential
        // we already hold is the one being rejected.
        if (auth && !retriedAfter401) {
          const state = this._readState();
          if (state && state.credential !== this.credential) {
            this.credential = state.credential;
            if (state.agentId) this.agentId = state.agentId;
            this._pendingPersist = false;
            this._pendingBaseCredential = null;
            return this._request(route, body, auth, true);
          }
        }
        this.stopped = true;
        return null;
      }
      if (!res.ok) throw new Error("http " + res.status);
      this.failures = 0; this.backoffMs = 1000;
      return await res.json().catch(() => ({}));
    } catch {
      clearTimeout(timer);
      this.failures += 1;
      if (this.failures >= 5) { this.circuitOpenUntil = Date.now() + 60000; this.failures = 0; }
      return null;
    }
  }

  // ---- inventory / posture --------------------------------------
  dependencies() {
    const out = [];
    try {
      const lockPath = path.join(process.cwd(), "package-lock.json");
      const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
      const pkgs = lock.packages || {};
      for (const [where, meta] of Object.entries(pkgs)) {
        if (!where || !meta || !meta.version) continue;
        const name = where.split("node_modules/").pop();
        out.push({ name, version: String(meta.version), ecosystem: "npm", direct: false });
        if (out.length >= 1000) break;
      }
      if (out.length) return out;
    } catch {}
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(process.cwd(), "package.json"), "utf8"));
      for (const [name, range] of Object.entries({ ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) })) {
        out.push({ name, version: String(range).replace(/^[\^~>=<\s]+/, ""), ecosystem: "npm", direct: true });
      }
    } catch {}
    return out.slice(0, 1000);
  }
  posture() {
    const s = secretPosture(this.secret !== undefined ? this.secret : (process.env.SESSION_SECRET || process.env.APP_SECRET || process.env.JWT_SECRET));
    const expected = ["content-security-policy", "x-content-type-options", "x-frame-options", "strict-transport-security"];
    const have = this.securityHeaders ? this.securityHeaders.map(h => String(h).toLowerCase()) : null;
    return {
      debug_enabled: this.environment !== "production" && process.env.NODE_ENV !== "production" ? false : !!process.env.DEBUG,
      weak_secret: s.weak, missing_secret: s.missing,
      cors_wildcard: this.corsWildcard,
      missing_security_headers: have ? expected.filter(h => !have.includes(h)) : [],
      https_enabled: this.environment === "production",
    };
  }

  async heartbeat() {
    if (this._heartbeatPromise) return this._heartbeatPromise;
    this._heartbeatPromise = this._heartbeatOnce();
    try { return await this._heartbeatPromise; }
    finally { this._heartbeatPromise = null; }
  }
  async _retryPendingPersist() {
    const previousTimeout = this._lockTimeoutMs;
    this._lockTimeoutMs = Math.min(previousTimeout, 1000);
    let release = null;
    try { release = await this._acquireStateLock(); }
    finally { this._lockTimeoutMs = previousTimeout; }
    if (!release) return; // still contended; try again next heartbeat
    try {
      const state = this._readState();
      if (state && state.credential !== this.credential &&
          state.credential !== this._pendingBaseCredential &&
          (!state.agentId || !this.agentId || state.agentId === this.agentId)) {
        // Another instance persisted a newer rotation meanwhile
        // (a state credential equal to the base is just the old one).
        this.credential = state.credential;
        if (!this.agentId) this.agentId = state.agentId;
      } else {
        await this._persistCredentialLocked();
      }
      this._pendingPersist = false;
      this._pendingBaseCredential = null;
    } finally { release(); }
  }
  async _heartbeatOnce() {
    if (!this.stopped && this._pendingPersist && this.credential) {
      await this._retryPendingPersist().catch(() => {});
    }
    // Enroll is retried on the heartbeat timer: a transient backend
    // outage at boot must not leave the app unconnected forever.
    if (!this.stopped && !this.credential) this._loadState();
    if (!this.stopped && !this.credential && this.token) await this._enroll().catch(() => {});
    if (this.stopped || !this.credential) return null;
    const res = await this._request("/agents/sdk/heartbeat", {
      sequence: ++this.sequence, collected_at_unix: Math.floor(Date.now() / 1000),
      sdk_version: SDK_VERSION,
      app: { name: this.appName, language: "javascript", framework: this.framework, runtime: `node ${process.version}`, environment: this.environment, version: this.appVersion },
      dependencies: this.dependencies(), posture: this.posture(),
    });
    if (res) await this._applyServerState(res);
    await this._flush();
    return res;
  }

  async _applyServerState(res) {
    try {
      if (res.credential && res.credential !== this.credential) {
        const previous = this.credential;
        const release = await this._acquireStateLock();
        if (release) {
          try {
            const state = this._readState();
            if (state && state.credential !== previous && state.credential !== res.credential &&
                (!state.agentId || !this.agentId || state.agentId === this.agentId)) {
              // Another instance already persisted a newer rotation.
              this.credential = state.credential;
              if (!this.agentId) this.agentId = state.agentId;
            } else {
              this.credential = res.credential;
              await this._persistCredentialLocked();
            }
          } finally { release(); }
        } else {
          // No lock, no persistence: writing the state file or the
          // secret manager now could overwrite a newer credential
          // another instance is persisting. Keep the rotated
          // credential in memory and retry on the next heartbeat.
          this.credential = res.credential;
          this._pendingPersist = true;
          this._pendingBaseCredential = previous;
          this._warn("rotation-persist-deferred", "Credential rotated but the state lock was unavailable, so it was not persisted yet; it is held in memory and persistence will be retried on the next heartbeat.");
        }
      }
      if (res.command_public_key) this.publicKey = res.command_public_key;
      if (res.policy) this.policy = res.policy;
      for (const cmd of res.commands || []) this._execute(cmd).catch(() => {});
    } catch {}
  }

  // ---- events ----------------------------------------------------
  _enqueue(type, data) {
    try {
      if (this.queue.length >= 500) this.queue.shift();
      this.queue.push({ uid: crypto.randomUUID().replace(/-/g, "").slice(0, 32), type, at_unix: Math.floor(Date.now() / 1000), data });
      if (!this._flushTimer) {
        this._flushTimer = setTimeout(() => { this._flushTimer = null; this._flush().catch(() => {}); }, 1000);
        this._flushTimer.unref && this._flushTimer.unref();
      }
    } catch {}
  }
  async _flush(force = false) {
    if (!this.credential || !this.queue.length || (this.stopped && !force)) return;
    const batch = this.queue.splice(0, 100);
    const res = await this._request("/agents/sdk/events", { events: batch });
    if (res) { await this._applyServerState(res); if (this.queue.length) await this._flush(force); }
    else {
      this.queue = batch.concat(this.queue).slice(-500);
      const wait = Math.min(this.backoffMs, 300000) + Math.random() * 1000;
      this.backoffMs = Math.min(this.backoffMs * 2, 300000);
      if (!this._flushTimer) { this._flushTimer = setTimeout(() => { this._flushTimer = null; this._flush().catch(() => {}); }, wait); this._flushTimer.unref && this._flushTimer.unref(); }
    }
  }
  loginFailed({ username, ip } = {}) {
    this._enqueue("login_failed", { username: username ? String(username).slice(0, 128) : null, ip: ip || null });
    try {
      if (this.policy.modes && this.policy.modes.brute_force === "auto" && !this.policy.kill_switch && ip
          && !this.allowlistIps.has(ip) && process.env.ZIRVO_DISABLE_BLOCKS !== "1") {
        const key = ip + "|" + (username || "");
        const now = Date.now();
        const hits = (this._loginFailures.get(key) || []).filter(t => now - t < 600000);
        hits.push(now); this._loginFailures.set(key, hits);
        if (hits.length >= 20) {
          this.blockedIps.set(ip, now + 3600000);
          this._enqueue("local_action", { kind: "block_ip", ip, ttl_seconds: 3600, reason: "brute_force" });
        }
      }
    } catch {}
  }
  loginSucceeded({ username, ip, isAdmin } = {}) { this._enqueue("login_succeeded", { username: username ? String(username).slice(0, 128) : null, ip: ip || null, is_admin: !!isAdmin }); }
  adminAction({ username, action } = {}) { this._enqueue("admin_action", { username: username ? String(username).slice(0, 128) : null, action: String(action || "").slice(0, 128) }); }
  _enqueueError(errorType, message, stackSource) {
    const stackHash = crypto.createHash("sha256").update(String(stackSource)).digest("hex");
    const now = Date.now();
    if (now - this._errorWindowStart >= ERROR_WINDOW_MS) {
      this._errorWindowStart = now;
      this._errorWindowCount = 0;
      this._errorSeen.clear();
    }
    const same = this._errorSeen.get(stackHash) || 0;
    if (this._errorWindowCount >= ERROR_MAX_PER_WINDOW || same >= ERROR_MAX_SAME_PER_WINDOW) return;
    this._errorWindowCount += 1;
    this._errorSeen.set(stackHash, same + 1);
    this._enqueue("app_error", {
      error_type: redact(String(errorType || "Error")).slice(0, 64) || "Error",
      message: redact(String(message || "")), stack_hash: stackHash,
    });
  }
  captureError(error) {
    try {
      let raw;
      if (error && typeof error.message === "string" && error.message) raw = error.message;
      else if (typeof error === "string") raw = error;
      else {
        try { raw = JSON.stringify(error) || String(error); }
        catch { raw = String(error); }
      }
      const message = redact(String(raw).slice(0, 1024));
      this._enqueueError((error && error.name) || "Error", message,
        String((error && error.stack) || message));
    } catch {}
  }
  // Status code only: no URL, headers or body ever leave the app.
  _captureHttpError(status) {
    try {
      if (!this.autoCaptureErrors || !this._configured()) return;
      const code = Number(status);
      if (!Number.isInteger(code) || code < 500 || code > 599) return;
      this._enqueueError("HttpServerError", `HTTP ${code} response`, `http:${code}`);
    } catch {}
  }

  // ---- Onda 4 notices (closed schemas, metadata only) ------------
  // All four reuse the existing queue/flush rail to
  // POST /agents/sdk/events, are burst-capped per type, and are a
  // total no-op without a token/credential/state file. None throws
  // into the host app or waits on the network.
  _noticeAllowed(type, enabled) {
    try {
      if (!enabled || this.stopped || !this._configured()) return false;
      const now = Date.now();
      const window = this._noticeWindows.get(type);
      if (!window || now - window.start >= 60000) {
        this._noticeWindows.set(type, { start: now, count: 1 });
        return true;
      }
      if (window.count >= NOTICE_MAX_PER_MINUTE) return false;
      window.count += 1;
      return true;
    } catch { return false; }
  }
  _drainErrorGroups() {
    try {
      if (this._errorGroupTimer) {
        clearTimeout(this._errorGroupTimer);
        this._errorGroupTimer = null;
      }
      for (const notice of this._errorGroups.values()) {
        this._enqueue("error_group", notice);
      }
      this._errorGroups.clear();
    } catch {}
  }
  // Aggregate one occurrence of an error into its group. Only a
  // local fingerprint, capped error type, route template (no query,
  // no concrete ids), status class, aggregated count and capped
  // release are sent — never the message or the stack. Groups are
  // flushed after a 60s window, on flush() and on stop().
  errorGroup(error, options = {}) {
    try {
      if (!this.errorGroups || this.stopped || !this._configured()) return;
      if (!options || typeof options !== "object" || Array.isArray(options)) options = {};
      const errorType = cappedToken(
        (error && typeof error.name === "string" && error.name)
          || options.errorType || "Error", 64) || "Error";
      const route = routeTemplate(options.routeTemplate || options.route);
      const klass = statusClass(options.statusClass, options.status);
      const release = cappedToken(options.release, 64) || this.release;
      const fingerprint = errorFingerprint(errorType, route, klass, error);
      const existing = this._errorGroups.get(fingerprint);
      if (existing) {
        existing.count = Math.min(existing.count + 1, ERROR_GROUP_MAX_COUNT);
        return;
      }
      if (this._errorGroups.size >= ERROR_GROUP_MAX_DISTINCT) return;
      if (!this._noticeAllowed("error_group", true)) return;
      const notice = { fingerprint, error_type: errorType, count: 1 };
      if (route) notice.route_template = route;
      if (klass) notice.status_class = klass;
      if (release) notice.release = release;
      this._errorGroups.set(fingerprint, notice);
      if (!this._errorGroupTimer) {
        this._errorGroupTimer = setTimeout(() => {
          this._errorGroupTimer = null;
          this._drainErrorGroups();
        }, this._errorGroupWindowMs);
        this._errorGroupTimer.unref && this._errorGroupTimer.unref();
      }
    } catch {}
  }
  // Mark a deploy/config/dependency/feature-flag change. No actor,
  // no email; commit is a short hex hash only.
  changeMarker(input = {}) {
    try {
      if (!input || typeof input !== "object" || Array.isArray(input)) return;
      if (!CHANGE_KINDS.has(input.kind)) return;
      if (!this._noticeAllowed("change_marker", this.changeMarkers)) return;
      const notice = {
        kind: input.kind,
        environment: cappedSlug(input.environment || this.environment, 32) || "production",
      };
      const version = cappedToken(input.version, 64);
      if (version) notice.version = version;
      if (typeof input.commit === "string" && /^[0-9a-f]{7,40}$/i.test(input.commit.trim())) {
        notice.commit = input.commit.trim().toLowerCase().slice(0, 12);
      }
      this._enqueue("change_marker", notice);
    } catch {}
  }
  markChange(input) { this.changeMarker(input); }
  // One job lifecycle ping. runId/order references are hashed
  // locally, so the opaque id sent can never carry client data.
  jobPing(input, phase, options = {}) {
    try {
      let data = {};
      if (typeof input === "string") data = { ...(options || {}), jobName: input, phase };
      else if (input && typeof input === "object" && !Array.isArray(input)) data = input;
      else return;
      const jobName = cappedSlug(data.jobName || data.job_name || data.name, 64);
      if (!jobName || !JOB_PHASES.has(data.phase)) return;
      if (!this._noticeAllowed("job_run", this.jobRuns)) return;
      const notice = {
        job_name: jobName,
        phase: data.phase,
        run_id: data.runId || data.run_id
          ? hash32(data.runId || data.run_id)
          : crypto.randomUUID().replace(/-/g, "").slice(0, 32),
      };
      const duration = cappedInt(data.durationMs ?? data.duration_ms, 0, 604800000);
      if (duration !== null && (data.durationMs !== undefined || data.duration_ms !== undefined)) {
        notice.duration_ms = duration;
      }
      const interval = cappedInt(
        data.expectedIntervalS ?? data.expected_interval_s, 1, 31622400);
      if (interval !== null
          && (data.expectedIntervalS !== undefined || data.expected_interval_s !== undefined)) {
        notice.expected_interval_s = interval;
      }
      this._enqueue("job_run", notice);
    } catch {}
  }
  // Run the client's job function, emitting started then
  // succeeded/failed. The function always runs exactly as given —
  // even unconfigured or opted out — concurrent runs of the same
  // job never block each other, and the original result/exception
  // is returned/rethrown untouched.
  async wrapJob(jobName, fn, options = {}) {
    if (typeof fn !== "function") throw new TypeError("wrapJob requires a function");
    const opts = options && typeof options === "object" && !Array.isArray(options) ? options : {};
    const runId = opts.runId || crypto.randomUUID();
    const startedAt = Date.now();
    this.jobPing({ jobName, phase: "started", runId,
      expectedIntervalS: opts.expectedIntervalS });
    try {
      const result = await fn();
      this.jobPing({ jobName, phase: "succeeded", runId,
        durationMs: Date.now() - startedAt,
        expectedIntervalS: opts.expectedIntervalS });
      return result;
    } catch (error) {
      this.jobPing({ jobName, phase: "failed", runId,
        durationMs: Date.now() - startedAt,
        expectedIntervalS: opts.expectedIntervalS });
      throw error;
    }
  }
  jobRun(jobName, fn, options) { return this.wrapJob(jobName, fn, options); }
  // Sale/checkout lifecycle metadata only: no amounts, no card
  // data, no payload. orderRef is hashed locally before sending.
  saleEvent(input = {}) {
    try {
      if (!input || typeof input !== "object" || Array.isArray(input)) return;
      if (!SALE_STAGES.has(input.stage) || !SALE_METHODS.has(input.method)) return;
      if (!this._noticeAllowed("sale_event", this.saleEvents)) return;
      const notice = { stage: input.stage, method: input.method };
      const errorCode = cappedToken(input.errorCode || input.error_code, 64);
      if (errorCode) notice.error_code = errorCode;
      const orderRef = input.orderRef || input.order_ref;
      if (orderRef !== undefined && orderRef !== null && String(orderRef)) {
        notice.order_ref = hash32(orderRef);
      }
      this._enqueue("sale_event", notice);
    } catch {}
  }

  // ---- enforcement (middleware path: O(1), no I/O) ---------------
  isBlocked({ ip, userId } = {}) {
    try {
      if (process.env.ZIRVO_DISABLE_BLOCKS === "1") return false;
      const now = Date.now();
      if (ip && this.blockedIps.get(ip) > now) return true;
      if (userId !== undefined && userId !== null && this.blockedUsers.get(String(userId)) > now) return true;
      return false;
    } catch { return false; }
  }
  killSwitchEnabled(feature) { try { return !!this.killSwitches.get(String(feature)); } catch { return false; } }

  // Express/Connect middleware. Also usable as a plain (req,res,next).
  middleware() {
    return (req, res, next) => {
      try {
        if (this.autoCaptureErrors && res && typeof res.once === "function"
            && !observedResponses.has(res)) {
          observedResponses.add(res);
          res.once("finish", () => this._captureHttpError(res.statusCode));
        }
      } catch {}
      try {
        const ip = (req.headers && (req.headers["x-forwarded-for"] || "").split(",")[0].trim()) || (req.socket && req.socket.remoteAddress) || null;
        const userId = req.user && (req.user.id !== undefined ? req.user.id : req.user.userId);
        if (this.isBlocked({ ip, userId })) { res.statusCode = 403; res.end("Forbidden"); return; }
      } catch {}
      if (typeof next === "function") next();
    };
  }
  // Next.js route-handler wrapper: export const GET = zirvo.wrap(handler)
  wrap(handler) {
    return async (req, ...rest) => {
      try {
        const ip = req.headers && typeof req.headers.get === "function" ? (req.headers.get("x-forwarded-for") || "").split(",")[0].trim() : null;
        if (this.isBlocked({ ip })) return new Response("Forbidden", { status: 403 });
      } catch {}
      try {
        const result = await handler(req, ...rest);
        if (result && typeof result.status === "number") this._captureHttpError(result.status);
        return result;
      } catch (error) {
        if (this.autoCaptureErrors) this.captureError(error);
        throw error;
      }
    };
  }

  // ---- signed commands ------------------------------------------
  _verify(cmd) {
    try {
      if (!this.publicKey || !cmd || !cmd.signature) return false;
      if (this.agentId && cmd.agent_id != null && String(cmd.agent_id) !== String(this.agentId)) return false;
      if (this.seenCommands.has(cmd.command_id)) return false;
      const expires = Math.floor(new Date(cmd.expires_at).getTime() / 1000);
      if (!expires || expires < Math.floor(Date.now() / 1000)) return false;
      const canonicalStr = `${cmd.command_id}|${cmd.agent_id}|${cmd.action_type}|${canonical(cmd.params)}|${cmd.nonce}|${expires}|dry_run=${cmd.dry_run ? 1 : 0}`;
      const key = crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(this.publicKey, "base64")]), format: "der", type: "spki" });
      const ok = crypto.verify(null, Buffer.from(canonicalStr), key, Buffer.from(cmd.signature, "base64"));
      if (ok) { this.seenCommands.add(cmd.command_id); if (this.seenCommands.size > 1000) this.seenCommands.clear(); }
      return ok;
    } catch { return false; }
  }
  async _execute(cmd) {
    let status = "done", detail = "ok", undo = null;
    try {
      if (!this._verify(cmd)) { status = "failed"; detail = "signature_invalid_or_replay"; }
      else if (cmd.dry_run) { detail = "dry_run"; }
      else {
        const p = cmd.params || {};
        const ttl = Math.min(Math.max(Number(p.ttl_seconds) || 3600, 60), 86400);
        switch (cmd.action_type) {
          case "block_ip":
            if (this.allowlistIps.has(p.ip)) { status = "failed"; detail = "allowlisted"; break; }
            this.blockedIps.set(p.ip, Date.now() + ttl * 1000); undo = { ip: p.ip }; break;
          case "unblock_ip": this.blockedIps.delete(p.ip); break;
          case "block_user":
            if (this.ownerUserIds.has(String(p.user_id))) { status = "failed"; detail = "owner_protected"; break; }
            this.blockedUsers.set(String(p.user_id), Date.now() + ttl * 1000); undo = { user_id: String(p.user_id) }; break;
          case "unblock_user": this.blockedUsers.delete(String(p.user_id)); break;
          case "revoke_sessions":
            if (!this.onRevokeSessions) { status = "failed"; detail = "callback_not_registered"; break; }
            await this.onRevokeSessions(String(p.user_id)); break;
          case "set_kill_switch":
            this.killSwitches.set(String(p.feature), !!p.enabled);
            if (this.onKillSwitch) await this.onKillSwitch(String(p.feature), !!p.enabled);
            undo = { feature: String(p.feature), enabled: !p.enabled }; break;
          default: status = "failed"; detail = "unknown_action";
        }
      }
    } catch { status = "failed"; detail = "execution_error"; }
    this._enqueue(status === "done" ? "action_executed" : "action_failed",
      { action_id: cmd && cmd.command_id, kind: cmd && cmd.action_type, result: status, detail });
    if (cmd && cmd.command_id) {
      await this._request(`/agents/sdk/actions/${cmd.command_id}/result`, { status, detail, undo }).catch(() => null);
    }
  }
}

module.exports = { Zirvo, SDK_VERSION, redact, canonical };
