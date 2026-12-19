export interface ZirvoOptions {
  endpoint?: string; token?: string; credential?: string; agentId?: string;
  commandPublicKey?: string; appName?: string; framework?: string;
  environment?: string; appVersion?: string; secret?: string;
  corsWildcard?: boolean; securityHeaders?: string[];
  allowlistIps?: string[]; ownerUserIds?: Array<string | number>;
  onRevokeSessions?: (userId: string) => Promise<void> | void;
  onKillSwitch?: (feature: string, enabled: boolean) => Promise<void> | void;
  onCredential?: (credential: string, agentId: string | null) => void;
}
export declare class Zirvo {
  constructor(options?: ZirvoOptions);
  start(): Promise<boolean>; stop(): void; heartbeat(): Promise<unknown>;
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
