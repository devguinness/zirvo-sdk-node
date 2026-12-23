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
  onRevokeSessions?: (userId: string) => Promise<void> | void;
  onKillSwitch?: (feature: string, enabled: boolean) => Promise<void> | void;
  onCredential?: (credential: string, agentId: string | null) => Promise<void> | void;
}
export declare class Zirvo {
  constructor(options?: ZirvoOptions);
  start(): Promise<boolean>; stop(): Promise<void>; heartbeat(): Promise<unknown>;
  loginFailed(input?: { username?: string; ip?: string }): void;
  loginSucceeded(input?: { username?: string; ip?: string; isAdmin?: boolean }): void;
  adminAction(input?: { username?: string; action?: string }): void;
  captureError(error: unknown): void;
  isBlocked(input?: { ip?: string; userId?: string | number }): boolean;
  killSwitchEnabled(feature: string): boolean;
  middleware(): (req: any, res: any, next?: () => void) => void;
  wrap<T extends (...args: any[]) => any>(handler: T): T;
}
export declare const SDK_VERSION: string;
