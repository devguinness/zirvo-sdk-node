"use strict";
// Zirvo SDK for Node.js. Zero dependencies. Silent-failure by
// design: nothing here throws into the host app, blocks a request
// path, or waits on the network outside its own timers.
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const SDK_VERSION = "1.0.1";
// Production backend origin, the same one the host agent enrolls
// against. Override with ZIRVO_ENDPOINT.
const DEFAULT_ENDPOINT = "https://zirvobackend.squareweb.app";
const WEAK_SECRETS = new Set(["secret","password","changeme","dev","test","123456","letmein","default","your-secret","supersecret"]);

function redact(text) {
  if (typeof text !== "string") return "";
  return text
    .replace(/(authorization|cookie|password|passwd|token|secret|api[_-]?key)\s*[:=]\s*\S+/gi, "$1=[redacted]")
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/g, "Bearer [redacted]")
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[email]")
    .slice(0, 256);
}
function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  return "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
}
function secretPosture(value) {
  if (value === undefined || value === null || value === "") return { missing: true, weak: false };
  const v = String(value);
  return { missing: false, weak: v.length < 16 || WEAK_SECRETS.has(v.toLowerCase()) };
}

class Zirvo {
  constructor(options = {}) {
    if (!options || typeof options !== "object") options = {};
    this.endpoint = (options.endpoint || process.env.ZIRVO_ENDPOINT || DEFAULT_ENDPOINT).replace(/\/$/, "");
    this.token = options.token || process.env.ZIRVO_ENROLL_TOKEN || null;
    this.credential = options.credential || process.env.ZIRVO_CREDENTIAL || null;
    this.agentId = options.agentId || process.env.ZIRVO_AGENT_ID || null;
    this.publicKey = options.commandPublicKey || process.env.ZIRVO_COMMAND_PUBLIC_KEY || null;
    this.appName = String(options.appName || "node-app");
    this.framework = String(options.framework || "node");
    this.environment = options.environment || process.env.NODE_ENV || "production";
    this.appVersion = options.appVersion || "0.0.0";
    this.secret = options.secret; // inspected locally only, never sent
    this.corsWildcard = !!options.corsWildcard;
    this.securityHeaders = options.securityHeaders || null; // array of header names the app sets
    this.allowlistIps = new Set(Array.isArray(options.allowlistIps) ? options.allowlistIps : []);
    this.ownerUserIds = new Set((Array.isArray(options.ownerUserIds) ? options.ownerUserIds : []).map(String));
    this.onRevokeSessions = options.onRevokeSessions || null;
    this.onKillSwitch = options.onKillSwitch || null;
    this.onCredential = options.onCredential || null; // persist it: enroll token is single-use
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
  }

  // ---- lifecycle -------------------------------------------------
  async start() {
    try {
      if (!this.credential && this.token) await this._enroll();
      if (!this.credential && !this.token) return false;
      if (this.credential) await this.heartbeat();
      // Keep retrying on the timer after a transient boot failure;
      // a rejected token sets stopped and ends the retries.
      if (!this.stopped && !this._timer) {
        this._timer = setInterval(() => { this.heartbeat().catch(() => {}); }, 300000);
        this._timer.unref && this._timer.unref();
      }
      return !!this.credential;
    } catch { return false; }
  }
  stop() { this.stopped = true; if (this._timer) clearInterval(this._timer); if (this._flushTimer) clearTimeout(this._flushTimer); }

  async _enroll() {
    const res = await this._request("/agents/enroll", {
      token: this.token, hostname: this.appName.slice(0, 128), agent_version: SDK_VERSION,
      os: `node ${process.version}`, arch: this.framework.slice(0, 32), mode: "sdk_node",
    }, false);
    if (res && res.credential) {
      this.credential = res.credential; this.agentId = res.agent_id;
      if (this.onCredential) { try { this.onCredential(res.credential, res.agent_id); } catch {} }
      if (res.command_public_key) this.publicKey = res.command_public_key;
    }
  }

  async _request(route, body, auth = true) {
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
      if (res.status === 401) { this.stopped = true; return null; }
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
    // Enroll is retried on the heartbeat timer: a transient backend
    // outage at boot must not leave the app unconnected forever.
    if (!this.stopped && !this.credential && this.token) await this._enroll().catch(() => {});
    if (this.stopped || !this.credential) return null;
    const res = await this._request("/agents/sdk/heartbeat", {
      sequence: ++this.sequence, collected_at_unix: Math.floor(Date.now() / 1000),
      sdk_version: SDK_VERSION,
      app: { name: this.appName, language: "javascript", framework: this.framework, runtime: `node ${process.version}`, environment: this.environment, version: this.appVersion },
      dependencies: this.dependencies(), posture: this.posture(),
    });
    if (res) this._applyServerState(res);
    await this._flush();
    return res;
  }

  _applyServerState(res) {
    try {
      if (res.credential && res.credential !== this.credential) {
        this.credential = res.credential;
        if (this.onCredential) { try { this.onCredential(res.credential, this.agentId); } catch {} }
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
  async _flush() {
    if (!this.credential || !this.queue.length || this.stopped) return;
    const batch = this.queue.splice(0, 100);
    const res = await this._request("/agents/sdk/events", { events: batch });
    if (res) { this._applyServerState(res); if (this.queue.length) await this._flush(); }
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
  captureError(error) {
    try {
      const message = redact(error && error.message ? error.message : String(error));
      const stackHash = crypto.createHash("sha256").update(String(error && error.stack || message)).digest("hex");
      this._enqueue("app_error", { error_type: (error && error.name) || "Error", message, stack_hash: stackHash });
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
      try { return await handler(req, ...rest); }
      catch (error) { this.captureError(error); throw error; }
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
