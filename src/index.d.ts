// The constructor never throws into your app: options with the wrong
// type are ignored and fall back to environment variables or safe
// defaults. Without a token, saved credential or state file the SDK
// is a no-op and logs a warning saying so.
export interface ZirvoOptions {
  endpoint?: string; token?: string; credential?: string; agentId?: string;
  commandPublicKey?: string; stateFile?: string;
  appName?: string; framework?: string;
  environment?: string; appVersion?: string; secret?: string;
  corsWildcard?: boolean; securityHeaders?: string[];
  allowlistIps?: string[]; ownerUserIds?: Array<string | number>;
  // Automatic capture of uncaught exceptions, unhandled rejections
  // and 5xx responses (middleware/wrap). On by default once start()
  // runs with a token or credential; set false (or
  // ZIRVO_DISABLE_ERROR_CAPTURE=1) to opt out. Manual captureError
  // always works. Crash behavior is preserved: with no handler of
  // your own the process still exits 1; your handlers keep control.
  autoCaptureErrors?: boolean;
  // Release label attached to error groups (capped, identifier-shaped).
  // Defaults to appVersion when set.
  release?: string;
  // Per-capability opt-out for the metadata-only notices below.
  // Each is on by default once configured; disabling one never
  // affects the others. Env equivalents: ZIRVO_DISABLE_ERROR_GROUPS,
  // ZIRVO_DISABLE_CHANGE_MARKERS, ZIRVO_DISABLE_JOB_RUNS and
  // ZIRVO_DISABLE_SALE_EVENTS (all "=1"). wrapJob still runs your
  // function when jobRuns is off.
  errorGroups?: boolean;
  changeMarkers?: boolean;
  jobRuns?: boolean;
  saleEvents?: boolean;
  onRevokeSessions?: (userId: string) => Promise<void> | void;
  onKillSwitch?: (feature: string, enabled: boolean) => Promise<void> | void;
  onCredential?: (credential: string, agentId: string | null) => Promise<void> | void;
}

export interface ErrorGroupOptions {
  /** Route template, e.g. "/users/:id". Concrete ids, query strings
   *  and fragments are stripped locally before sending. */
  routeTemplate?: string;
  /** HTTP status code; sent only as its class ("5xx"). */
  status?: number;
  statusClass?: "1xx" | "2xx" | "3xx" | "4xx" | "5xx";
  /** Capped release label; defaults to the configured release. */
  release?: string;
  errorType?: string;
}

export type ChangeKind = "deploy" | "config" | "dependency" | "feature_flag";
export interface ChangeMarkerInput {
  kind: ChangeKind;
  /** Capped version label. Never an actor or email. */
  version?: string;
  /** Short commit hash (7-40 hex chars); sent truncated to 12. */
  commit?: string;
  /** Capped environment slug; defaults to the configured environment. */
  environment?: string;
}

export type JobPhase = "started" | "succeeded" | "failed";
export interface JobPingInput {
  /** Job name; sent as a capped slug. */
  jobName: string;
  phase: JobPhase;
  /** Opaque run reference; hashed locally before sending. */
  runId?: string;
  /** Capped at 7 days. */
  durationMs?: number;
  /** Expected cadence in seconds; capped at 366 days. */
  expectedIntervalS?: number;
}
export interface WrapJobOptions {
  runId?: string;
  expectedIntervalS?: number;
}

export type SaleStage =
  | "checkout_started" | "checkout_completed" | "checkout_failed"
  | "payment_succeeded" | "payment_failed"
  | "webhook_received" | "webhook_failed";
export type SaleMethod = "pix" | "card" | "boleto" | "other";
export interface SaleEventInput {
  stage: SaleStage;
  method: SaleMethod;
  /** Capped provider error code. Never a payload or message. */
  errorCode?: string;
  /** Order reference; hashed locally, only the hash is sent.
   *  Amounts and card data are never accepted or sent. */
  orderRef?: string;
}

export declare class Zirvo {
  constructor(options?: ZirvoOptions);
  start(): Promise<boolean>; stop(): Promise<void>; heartbeat(): Promise<unknown>;
  /** Send queued notices now, including aggregated error groups. */
  flush(): Promise<void>;
  loginFailed(input?: { username?: string; ip?: string }): void;
  loginSucceeded(input?: { username?: string; ip?: string; isAdmin?: boolean }): void;
  adminAction(input?: { username?: string; action?: string }): void;
  captureError(error: unknown): void;
  /** Aggregate an error occurrence into its group: local fingerprint,
   *  capped type, route template, status class, count and release.
   *  The message and stack never leave the app. */
  errorGroup(error: unknown, options?: ErrorGroupOptions): void;
  /** Mark a deploy/config/dependency/feature-flag change. */
  changeMarker(input: ChangeMarkerInput): void;
  markChange(input: ChangeMarkerInput): void;
  /** Emit one job lifecycle ping (started/succeeded/failed). */
  jobPing(input: JobPingInput): void;
  jobPing(jobName: string, phase: JobPhase,
    options?: Omit<JobPingInput, "jobName" | "phase">): void;
  /** Run fn, emitting started then succeeded/failed. fn always runs,
   *  concurrent runs never block each other, and the original
   *  result/exception passes through untouched. */
  wrapJob<T>(jobName: string, fn: () => Promise<T> | T,
    options?: WrapJobOptions): Promise<T>;
  jobRun<T>(jobName: string, fn: () => Promise<T> | T,
    options?: WrapJobOptions): Promise<T>;
  /** Checkout/payment lifecycle metadata only — no amounts, no card
   *  data, no payload. */
  saleEvent(input: SaleEventInput): void;
  isBlocked(input?: { ip?: string; userId?: string | number }): boolean;
  killSwitchEnabled(feature: string): boolean;
  middleware(): (req: any, res: any, next?: () => void) => void;
  wrap<T extends (...args: any[]) => any>(handler: T): T;
}
export declare const SDK_VERSION: string;
