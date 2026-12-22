/**
 * Control-plane configuration, read from environment (Railway injects these).
 * Certificate material is passed base64-encoded and decoded into memory — never
 * written to disk, never logged.
 */
export interface GatewayConfig {
  readonly listenPort: number;
  readonly upstreamHost: string;
  readonly upstreamPort: number;
  readonly upstreamTls: boolean;
  readonly caCert: Buffer;
  readonly serverCert: Buffer;
  readonly serverKey: Buffer;
  /** Connection string of the gateway's own audit / certificate-registry DB. */
  readonly auditDatabaseUrl: string;
  /** Max bytes of result data stored per statement (excess is truncated + flagged). */
  readonly auditResultMaxBytes: number;
  /** Max bytes of parameter values stored per statement. */
  readonly auditParamsMaxBytes: number;
  /** Max bytes of SQL text stored per statement. */
  readonly auditSqlMaxBytes: number;
  /** Event partitions older than this many months are dropped. */
  readonly auditRetentionMonths: number;
  /** Fallback poll interval for certificate registry changes (LISTEN/NOTIFY is primary). */
  readonly registryRefreshMs: number;
  /**
   * Whether the audit-before-execute INSERT waits for the audit DB to flush to
   * disk (default true: nothing runs unless its record is durable). Result
   * updates, session and access-log writes are always asynchronous-commit.
   */
  readonly auditSyncCommit: boolean;
  /**
   * Write statements of connections using one of these PostgreSQL users need
   * human approval (Telegram). Empty = approval is off.
   */
  readonly approvalPgUsers: readonly string[];
  readonly telegramBotToken: string | null;
  readonly telegramChatId: string | null;
  /** Telegram user ids allowed to press Approve / Deny. */
  readonly telegramApproverIds: readonly number[];
  /** `TELEGRAM_APPROVER_IDS=*`: any current member of the approval chat may decide. */
  readonly telegramApproversAny: boolean;
  readonly telegramApiBase: string;
  /** How long a write statement waits for a decision before it is refused. */
  readonly approvalTimeoutMs: number;
  /** Length of the "approve for this connection" window. */
  readonly approvalSessionWindowMs: number;
}

export class ConfigError extends Error {}

function required(env: NodeJS.ProcessEnv, name: string): string {
  const value = env[name];
  if (!value) {
    throw new ConfigError(`missing required env ${name}`);
  }
  return value;
}

function decodeB64(env: NodeJS.ProcessEnv, name: string): Buffer {
  return Buffer.from(required(env, name), 'base64');
}

function positiveInt(env: NodeJS.ProcessEnv, name: string, fallback: number): number {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) {
    throw new ConfigError(`env ${name} must be a positive integer`);
  }
  return n;
}

function list(env: NodeJS.ProcessEnv, name: string): string[] {
  return (env[name] ?? '')
    .split(',')
    .map((v) => v.trim())
    .filter((v) => v !== '');
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): GatewayConfig {
  const approvalPgUsers = list(env, 'APPROVAL_PG_USERS');
  const approverEntries = list(env, 'TELEGRAM_APPROVER_IDS');
  const telegramApproversAny = approverEntries.length === 1 && approverEntries[0] === '*';
  const telegramApproverIds = (telegramApproversAny ? [] : approverEntries).map((v) => {
    if (!/^\d+$/.test(v)) throw new ConfigError('env TELEGRAM_APPROVER_IDS must be "*" or comma-separated numeric ids');
    return Number(v);
  });
  const telegramBotToken = env.TELEGRAM_BOT_TOKEN || null;
  const telegramChatId = env.TELEGRAM_APPROVAL_CHAT_ID || null;
  if (approvalPgUsers.length > 0 && (!telegramBotToken || !telegramChatId || (!telegramApproversAny && telegramApproverIds.length === 0))) {
    // Approval was asked for but cannot be performed: refuse to start rather than run ungated.
    throw new ConfigError(
      'APPROVAL_PG_USERS is set but TELEGRAM_BOT_TOKEN, TELEGRAM_APPROVAL_CHAT_ID and TELEGRAM_APPROVER_IDS are required',
    );
  }
  return {
    listenPort: Number(env.PORT ?? 6432),
    upstreamHost: required(env, 'UPSTREAM_HOST'),
    upstreamPort: Number(env.UPSTREAM_PORT ?? 5432),
    upstreamTls: ['1', 'true', 'yes'].includes(
      (env.UPSTREAM_TLS ?? 'false').toLowerCase(),
    ),
    caCert: decodeB64(env, 'CA_CERT_B64'),
    serverCert: decodeB64(env, 'SERVER_CERT_B64'),
    serverKey: decodeB64(env, 'SERVER_KEY_B64'),
    auditDatabaseUrl: required(env, 'AUDIT_DATABASE_URL'),
    auditResultMaxBytes: positiveInt(env, 'AUDIT_RESULT_MAX_BYTES', 256 * 1024),
    auditParamsMaxBytes: positiveInt(env, 'AUDIT_PARAMS_MAX_BYTES', 16 * 1024),
    auditSqlMaxBytes: positiveInt(env, 'AUDIT_SQL_MAX_BYTES', 64 * 1024),
    auditRetentionMonths: positiveInt(env, 'AUDIT_RETENTION_MONTHS', 3),
    registryRefreshMs: positiveInt(env, 'REGISTRY_REFRESH_MS', 15_000),
    auditSyncCommit: !['0', 'false', 'no', 'off'].includes(
      (env.AUDIT_SYNC_COMMIT ?? 'true').toLowerCase(),
    ),
    approvalPgUsers,
    telegramBotToken,
    telegramChatId,
    telegramApproverIds,
    telegramApproversAny,
    telegramApiBase: (env.TELEGRAM_API_BASE ?? 'https://api.telegram.org').replace(/\/+$/, ''),
    approvalTimeoutMs: positiveInt(env, 'APPROVAL_TIMEOUT_SECONDS', 150) * 1000,
    approvalSessionWindowMs: positiveInt(env, 'APPROVAL_SESSION_MINUTES', 10) * 60_000,
  };
}

/**
 * Config for admin CLI commands (`node main.js cert ...`): only the audit DB
 * and the CA certificate are needed — no listener, no server keypair.
 */
export interface CliConfig {
  readonly auditDatabaseUrl: string;
  readonly caCert: Buffer;
}

export function loadCliConfig(env: NodeJS.ProcessEnv = process.env): CliConfig {
  return {
    auditDatabaseUrl: required(env, 'AUDIT_DATABASE_URL'),
    caCert: decodeB64(env, 'CA_CERT_B64'),
  };
}

export const GATEWAY_CONFIG = Symbol('GATEWAY_CONFIG');
