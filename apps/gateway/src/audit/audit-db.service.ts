import {
  Inject,
  Injectable,
  Logger,
  OnApplicationShutdown,
  OnModuleInit,
} from '@nestjs/common';
import pg from 'pg';

import { GATEWAY_CONFIG, type GatewayConfig } from '../config';
import { PARTITIONED_TABLES, type PartitionedTable } from './schema';

export interface SessionOpen {
  readonly cn: string;
  readonly certSerial: string;
  readonly certFingerprint: string;
  readonly edge: string;
}

export interface EventBegin {
  readonly sessionId: string;
  readonly cn: string;
  readonly certSerial: string;
  readonly pgUser: string | null;
  readonly pgDatabase: string | null;
  readonly kind: 'simple' | 'extended' | 'function';
  readonly sql: string;
  readonly sqlTruncated: boolean;
  readonly params: ReadonlyArray<string | null> | null;
  readonly paramsTruncated: boolean;
  /** 'pending' = waiting for a human decision before the statement may run. */
  readonly initial?: 'running' | 'pending';
  /** Set when the statement runs under an earlier "approve for this connection" grant. */
  readonly approval?: 'session' | null;
}

export type EventStatus = 'ok' | 'error' | 'aborted' | 'interrupted';

export type ApprovalResult =
  | 'approved'
  | 'session'
  | 'denied'
  | 'timeout'
  | 'cancelled'
  | 'unavailable';

export interface EventFinish {
  readonly status: EventStatus;
  readonly commandTags: readonly string[];
  readonly rowCount: number | null;
  readonly result: unknown;
  readonly resultBytes: number;
  readonly resultTruncated: boolean;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
}

/** Opaque handle: `ts` is kept as PG text so microsecond precision round-trips exactly. */
export interface RowRef {
  readonly id: string;
  readonly ts: string;
}

const PARTITION_NAME = /^(gw_[a-z]+)_(\d{4})_(\d{2})$/;
const PG_NO_PARTITION = '23514';
const HEALTH_PING_MS = 5_000;
const QUERY_TIMEOUT_MS = 5_000;
const MAINTENANCE_MS = 6 * 60 * 60 * 1000;
const REQUIRED_TABLES = ['gw_cert', 'gw_session', 'gw_event', 'gw_access'];

/**
 * Gateway-owned audit database: statement/session/access audit trail (monthly
 * partitions, old partitions dropped automatically) and the certificate
 * registry. Also the "can we audit right now?" signal — the gateway refuses
 * service whenever `isHealthy()` is false (fail closed).
 */
@Injectable()
export class AuditDbService implements OnModuleInit, OnApplicationShutdown {
  private readonly logger = new Logger(AuditDbService.name);
  /** Durable (synchronous-commit) pool: migrations, registry reads, audit-before-execute inserts. */
  readonly pool: pg.Pool;
  /** Asynchronous-commit pool for bookkeeping that need not survive a DB crash within ~0.6 s. */
  private readonly relaxedPool: pg.Pool;
  private healthy = false;
  private timers: NodeJS.Timeout[] = [];

  constructor(@Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig) {
    this.pool = new pg.Pool({
      connectionString: config.auditDatabaseUrl,
      max: 10,
      connectionTimeoutMillis: 3_000,
      idleTimeoutMillis: 30_000,
      // A hung (not just down) audit DB must also fail closed, not hang forever.
      query_timeout: QUERY_TIMEOUT_MS,
      options: '-c timezone=UTC',
    });
    this.relaxedPool = new pg.Pool({
      connectionString: config.auditDatabaseUrl,
      max: 6,
      connectionTimeoutMillis: 3_000,
      idleTimeoutMillis: 30_000,
      query_timeout: QUERY_TIMEOUT_MS,
      options: '-c timezone=UTC -c synchronous_commit=off',
    });
    // An idle-client error must never crash the process.
    for (const pool of [this.pool, this.relaxedPool]) {
      pool.on('error', (err) => {
        this.healthy = false;
        this.logger.error(`audit pool error: ${errMsg(err)}`);
      });
    }
  }

  private ready?: Promise<void>;

  /** Memoised init: dependants await this instead of relying on hook ordering. */
  ensureReady(): Promise<void> {
    return (this.ready ??= this.init());
  }

  onModuleInit(): Promise<void> {
    return this.ensureReady();
  }

  private async init(): Promise<void> {
    // Startup requires a working, migrated audit DB: no audit ⇒ no service.
    await this.verifySchema();
    await this.maintainPartitions();
    await this.sweepOrphans();
    this.healthy = true;
    this.timers.push(
      setInterval(() => void this.ping(), HEALTH_PING_MS),
      setInterval(
        () =>
          void this.maintainPartitions().catch((e) =>
            this.logger.error(`partition maintenance failed: ${errMsg(e)}`),
          ),
        MAINTENANCE_MS,
      ),
    );
    for (const t of this.timers) t.unref();
    this.logger.log(
      `audit db ready retention=${this.config.auditRetentionMonths}mo ` +
        `result_cap=${this.config.auditResultMaxBytes}B`,
    );
  }

  async onApplicationShutdown(): Promise<void> {
    for (const t of this.timers) clearInterval(t);
    await Promise.allSettled([this.pool.end(), this.relaxedPool.end()]);
  }

  isHealthy(): boolean {
    return this.healthy;
  }

  private async ping(): Promise<void> {
    try {
      await this.pool.query('SELECT 1');
      this.healthy = true;
    } catch (err) {
      if (this.healthy) this.logger.error(`audit db unreachable: ${errMsg(err)}`);
      this.healthy = false;
    }
  }

  // ---- schema check & partition lifecycle -----------------------------------

  /**
   * The schema is owned by Prisma Migrate (`scripts/db-migrate.mjs`, run before
   * the process starts). Refuse to serve against a database that was never
   * migrated or whose last migration did not finish.
   */
  private async verifySchema(): Promise<void> {
    const { rows } = await this.pool.query<{ missing: string[]; managed: boolean }>(
      `SELECT ARRAY(SELECT t FROM unnest($1::text[]) AS t WHERE to_regclass('public.' || t) IS NULL) AS missing,
              to_regclass('public._prisma_migrations') IS NOT NULL AS managed`,
      [REQUIRED_TABLES],
    );
    const { missing, managed } = rows[0];
    if (missing.length > 0) {
      throw new Error(
        `audit database is not migrated (missing: ${missing.join(', ')}); run scripts/db-migrate.mjs`,
      );
    }
    if (managed) {
      // Separate query: the table only exists once Prisma has run.
      const res = await this.pool.query<{ unfinished: string | null }>(
        `SELECT string_agg(migration_name, ', ') AS unfinished FROM _prisma_migrations
          WHERE finished_at IS NULL AND rolled_back_at IS NULL`,
      );
      if (res.rows[0].unfinished) {
        throw new Error(
          `audit database has an unfinished migration (${res.rows[0].unfinished}); resolve it first`,
        );
      }
    }
  }

  /**
   * Make sure current + next two months exist, and drop partitions whose whole
   * month is older than the retention window. Dropping a partition is
   * instantaneous and leaves no bloat (unlike DELETE).
   */
  async maintainPartitions(now: Date = new Date()): Promise<void> {
    for (const { table } of PARTITIONED_TABLES) {
      for (const offset of [0, 1, 2]) {
        await this.ensurePartition(table, monthStart(now, offset));
      }
    }
    const cutoff = new Date(
      Date.UTC(
        now.getUTCFullYear(),
        now.getUTCMonth() - this.config.auditRetentionMonths,
        now.getUTCDate(),
      ),
    );
    for (const { table } of PARTITIONED_TABLES) {
      const { rows } = await this.pool.query<{ relname: string }>(
        `SELECT c.relname
           FROM pg_inherits i
           JOIN pg_class c ON c.oid = i.inhrelid
           JOIN pg_class p ON p.oid = i.inhparent
          WHERE p.relname = $1`,
        [table],
      );
      for (const { relname } of rows) {
        const m = PARTITION_NAME.exec(relname);
        if (!m || m[1] !== table) continue; // never touch partitions we did not name
        const upper = new Date(Date.UTC(Number(m[2]), Number(m[3]), 1)); // first day of next month
        if (upper.getTime() <= cutoff.getTime()) {
          await this.pool.query(`DROP TABLE IF EXISTS ${relname}`);
          this.logger.log(`dropped expired partition ${relname}`);
        }
      }
    }
    // Month partitions can only be dropped whole, so the boundary month still
    // holds rows older than the window. Trim exactly those (partition pruning
    // limits the scan to that one partition) so "older than N months" is literal.
    // Only partitions we named ourselves are touched.
    for (const { table, column } of PARTITIONED_TABLES) {
      const res = await this.pool.query(
        `DELETE FROM ${table} WHERE ${column} < $1 AND tableoid::regclass::text ~ $2`,
        [cutoff, `^${table}_[0-9]{4}_[0-9]{2}$`],
      );
      if (res.rowCount) {
        this.logger.log(`trimmed ${res.rowCount} ${table} row(s) older than ${cutoff.toISOString().slice(0, 10)}`);
      }
    }
  }

  private async ensurePartition(table: PartitionedTable, from: Date): Promise<void> {
    const to = monthStart(from, 1);
    const name = `${table}_${from.getUTCFullYear()}_${String(from.getUTCMonth() + 1).padStart(2, '0')}`;
    await this.pool.query(
      `CREATE TABLE IF NOT EXISTS ${name} PARTITION OF ${table} ` +
        `FOR VALUES FROM ('${pgTs(from)}') TO ('${pgTs(to)}')`,
    );
  }

  /** Events left 'running' by a crashed/replaced instance are not live any more. */
  private async sweepOrphans(): Promise<void> {
    await this.pool.query(
      `UPDATE gw_event SET status = 'interrupted', finished_at = now()
        WHERE status IN ('running', 'pending') AND ts < now() - interval '10 minutes'`,
    );
  }

  // ---- sessions -------------------------------------------------------------

  async openSession(s: SessionOpen): Promise<RowRef> {
    const { rows } = await this.withPartitionRetry(() =>
      this.relaxedPool.query<{ id: string; opened_at: string }>(
        `INSERT INTO gw_session (cn, cert_serial, cert_fingerprint, edge)
         VALUES ($1, $2, $3, $4) RETURNING id::text, opened_at::text`,
        [s.cn, s.certSerial, s.certFingerprint, s.edge],
      ),
    );
    return { id: rows[0].id, ts: rows[0].opened_at };
  }

  async setSessionStartup(
    ref: RowRef,
    info: { user: string | null; database: string | null; application: string | null },
  ): Promise<void> {
    await this.relaxedPool.query(
      `UPDATE gw_session SET pg_user = $3, pg_database = $4, application_name = $5
        WHERE id = $1 AND opened_at = $2::timestamptz`,
      [ref.id, ref.ts, info.user, info.database, info.application],
    );
  }

  async closeSession(ref: RowRef, reason: string): Promise<void> {
    await this.relaxedPool.query(
      `UPDATE gw_session SET closed_at = now(), close_reason = $3
        WHERE id = $1 AND opened_at = $2::timestamptz`,
      [ref.id, ref.ts, reason],
    );
    await this.relaxedPool.query(
      `UPDATE gw_event SET status = 'interrupted', finished_at = now()
        WHERE session_id = $1 AND ts >= $2::timestamptz AND status IN ('running', 'pending')`,
      [ref.id, ref.ts],
    );
  }

  // ---- events ---------------------------------------------------------------

  /** Must succeed BEFORE the statement is forwarded upstream (audit-before-execute). */
  async beginEvent(e: EventBegin): Promise<RowRef> {
    const pool = this.config.auditSyncCommit ? this.pool : this.relaxedPool;
    const { rows } = await this.withPartitionRetry(() =>
      pool.query<{ id: string; ts: string }>(
        `INSERT INTO gw_event
           (session_id, cn, cert_serial, pg_user, pg_database, kind,
            sql, sql_truncated, params, params_truncated, status, approval)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11, $12)
         RETURNING id::text, ts::text`,
        [
          e.sessionId,
          e.cn,
          e.certSerial,
          e.pgUser,
          e.pgDatabase,
          e.kind,
          clean(e.sql),
          e.sqlTruncated,
          e.params === null ? null : JSON.stringify(e.params.map((p) => (p === null ? null : clean(p)))),
          e.paramsTruncated,
          e.initial ?? 'running',
          e.initial === 'pending' ? 'pending' : (e.approval ?? null),
        ],
      ),
    );
    return rows[0];
  }

  /**
   * Record the human decision. Approvals run on the durable pool and must
   * succeed before the statement is forwarded; refusals end the event as 'denied'.
   */
  async resolveApproval(ref: RowRef, result: ApprovalResult, by: string | null): Promise<void> {
    const ok = result === 'approved' || result === 'session';
    await this.pool.query(
      `UPDATE gw_event
          SET approval = $3, approved_by = $4, approved_at = now(),
              status = CASE WHEN $5 THEN 'running' ELSE 'denied' END,
              finished_at = CASE WHEN $5 THEN NULL ELSE now() END,
              duration_ms = CASE WHEN $5 THEN NULL ELSE (extract(epoch FROM (now() - ts)) * 1000)::int END,
              error_message = CASE WHEN $5 THEN NULL ELSE $6 END
        WHERE id = $1 AND ts = $2::timestamptz`,
      [ref.id, ref.ts, result, by, ok, `statement not executed: approval ${result}`],
    );
  }

  async finishEvent(ref: RowRef, f: EventFinish): Promise<void> {
    const run = (result: unknown) =>
      this.relaxedPool.query(
        `UPDATE gw_event
            SET status = $3, command_tags = $4, row_count = $5, result = $6::jsonb,
                result_bytes = $7, result_truncated = $8,
                error_code = $9, error_message = $10,
                finished_at = now(),
                duration_ms = (extract(epoch FROM (now() - ts)) * 1000)::int
          WHERE id = $1 AND ts = $2::timestamptz`,
        [
          ref.id,
          ref.ts,
          f.status,
          f.commandTags.length ? f.commandTags : null,
          f.rowCount,
          result === null || result === undefined ? null : JSON.stringify(result),
          f.resultBytes,
          f.resultTruncated,
          f.errorCode,
          f.errorMessage === null ? null : clean(f.errorMessage),
        ],
      );
    try {
      await run(f.result);
    } catch (err) {
      // Never lose the fact that a statement ran just because its payload could
      // not be serialised: retry without the payload and flag it.
      this.logger.warn(`finishEvent payload rejected (${errMsg(err)}); retrying without result`);
      await run({ error: 'result payload could not be stored' });
    }
  }

  // ---- access log -----------------------------------------------------------

  /** Best-effort: connection-level outcomes must not themselves break serving. */
  async logAccess(
    kind: string,
    info: { cn?: string | null; serial?: string | null; edge?: string | null; detail?: string | null },
  ): Promise<void> {
    try {
      await this.withPartitionRetry(() =>
        this.relaxedPool.query(
          `INSERT INTO gw_access (kind, cn, cert_serial, edge, detail)
           VALUES ($1, $2, $3, $4, $5)`,
          [kind, info.cn ?? null, info.serial ?? null, info.edge ?? null, info.detail ? clean(info.detail) : null],
        ),
      );
    } catch (err) {
      this.logger.warn(`access log write failed (${kind}): ${errMsg(err)}`);
    }
  }

  // ---- helpers --------------------------------------------------------------

  private async withPartitionRetry<T>(op: () => Promise<T>): Promise<T> {
    try {
      return await op();
    } catch (err) {
      if ((err as { code?: string }).code !== PG_NO_PARTITION) throw err;
      await this.maintainPartitions();
      return op();
    }
  }
}

function monthStart(d: Date, offset: number): Date {
  return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + offset, 1));
}

function pgTs(d: Date): string {
  return `${d.toISOString().slice(0, 10)} 00:00:00+00`;
}

/** Postgres text/jsonb cannot hold NUL. */
export function clean(s: string): string {
  return s.includes('\u0000') ? s.replaceAll('\u0000', '�') : s;
}

function errMsg(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
