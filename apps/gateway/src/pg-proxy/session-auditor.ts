import { Logger } from '@nestjs/common';

import { classifyStatement, type StatementClass } from '../approval/statement-classifier';
import type { ApprovalGate } from '../approval/telegram-approval.service';
import type {
  AuditDbService,
  EventFinish,
  EventStatus,
  RowRef,
} from '../audit/audit-db.service';
import type { GatewayConfig } from '../config';
import {
  type BindMsg,
  type ColumnInfo,
  type Frame,
  type PgError,
  parseBind,
  parseClose,
  parseCommandTag,
  parseDataRow,
  parseErrorResponse,
  parseExecute,
  parseParse,
  parseRowDescription,
  parseStartup,
  tagRowCount,
  utf8Capped,
} from './pg-wire';

/** Thrown when a statement cannot be recorded; the connection must be dropped. */
export class AuditUnavailableError extends Error {}

/** Thrown when a write statement was not approved; the statement is not forwarded. */
export class ApprovalDeniedError extends Error {
  constructor(readonly outcome: 'denied' | 'timeout' | 'cancelled' | 'unavailable') {
    super(`statement not approved: ${outcome}`);
  }
}

/** Anything we could not classify is treated as a write. */
const UNKNOWN_WRITE: StatementClass = { kind: 'write', reason: 'not analysed' };
const FULL_SQL_BYTES = 1_048_576;

interface Stmt {
  sql: string;
  truncated: boolean;
  /** Classification of the FULL text (the stored sql may be truncated). Only set when approval applies. */
  cls?: StatementClass;
}

const MAX_TRACKED = 2_000; // named statements / portals remembered per connection

interface ResultSet {
  columns: string[] | null;
  formats: number[] | null;
  rows: Array<Array<string | null>>;
  command: string | null;
  rowCount: number;
  closed: boolean;
}

/** Collects what the server returned for one statement, up to a byte budget. */
class ResultCapture {
  private readonly sets: ResultSet[] = [];
  bytes = 0;
  truncated = false;
  totalRows = 0;

  constructor(
    private readonly limit: number,
    private readonly bindFormats: readonly number[],
  ) {}

  startSet(cols: readonly ColumnInfo[]): void {
    this.sets.push({
      columns: cols.map((c) => c.name),
      formats: cols.map((c) => c.format),
      rows: [],
      command: null,
      rowCount: 0,
      closed: false,
    });
    this.bytes += cols.reduce((n, c) => n + c.name.length + 4, 0);
  }

  private current(): ResultSet {
    const last = this.sets[this.sets.length - 1];
    if (last && !last.closed) return last;
    const set: ResultSet = {
      columns: null,
      formats: null,
      rows: [],
      command: null,
      rowCount: 0,
      closed: false,
    };
    this.sets.push(set);
    return set;
  }

  private formatOf(set: ResultSet, i: number): number {
    if (set.formats) return set.formats[i] ?? 0;
    if (this.bindFormats.length === 0) return 0;
    if (this.bindFormats.length === 1) return this.bindFormats[0];
    return this.bindFormats[i] ?? 0;
  }

  addRow(body: Buffer): void {
    const set = this.current();
    set.rowCount++;
    this.totalRows++;
    if (this.truncated) return;
    const cells = parseDataRow(body);
    if (!cells) {
      this.truncated = true;
      return;
    }
    const row: Array<string | null> = [];
    for (let i = 0; i < cells.length; i++) {
      const cell = cells[i];
      if (cell === null) {
        row.push(null);
        this.bytes += 4;
        continue;
      }
      const remaining = this.limit - this.bytes;
      if (remaining <= 0) {
        this.truncated = true;
        break;
      }
      const len = cell[1] - cell[0];
      const binary = this.formatOf(set, i) === 1;
      // Hex doubles the size, so spend half the byte budget per binary byte.
      const take = Math.min(len, binary ? Math.floor(remaining / 2) : remaining);
      row.push(
        binary
          ? '\\x' + body.toString('hex', cell[0], cell[0] + take)
          : body.toString('utf8', cell[0], cell[0] + take),
      );
      this.bytes += (binary ? take * 2 : take) + 4;
      if (take < len) {
        this.truncated = true;
        break;
      }
    }
    if (row.length > 0) set.rows.push(row);
  }

  /** COPY ... TO STDOUT data frames: one text chunk per row. */
  addCopyData(body: Buffer): void {
    const set = this.current();
    set.rowCount++;
    this.totalRows++;
    if (this.truncated) return;
    const remaining = this.limit - this.bytes;
    if (remaining <= 0) {
      this.truncated = true;
      return;
    }
    const { text, truncated } = utf8Capped(body, 0, body.length, remaining);
    set.rows.push([text]);
    this.bytes += Math.min(body.length, remaining) + 4;
    if (truncated) this.truncated = true;
  }

  complete(tag: string): void {
    const set = this.current();
    set.command = tag;
    const n = tagRowCount(tag);
    if (n !== null) set.rowCount = n;
    set.closed = true;
  }

  toJson(): unknown {
    if (this.sets.length === 0) return null;
    return {
      sets: this.sets.map((s) => ({
        columns: s.columns,
        rows: s.rows,
        command: s.command,
        row_count: s.rowCount,
      })),
      truncated: this.truncated,
    };
  }
}

/** What the client sent since its previous Sync (needed to audit failed prepares). */
interface Batch {
  sql: Stmt | null;
  params: ReadonlyArray<string | null> | null;
  paramsTruncated: boolean;
  execs: number;
}

const newBatch = (): Batch => ({ sql: null, params: null, paramsTruncated: false, execs: 0 });

interface Pending {
  readonly kind: 'exec' | 'simple' | 'sync';
  readonly ref?: RowRef;
  readonly capture?: ResultCapture;
  readonly tags: string[];
  /** Only on sync markers: the client batch this Sync closes. */
  readonly batch?: Batch;
  error?: PgError;
}

/**
 * Per-connection statement auditor.
 *
 * Client → server: every statement is recorded in the audit DB BEFORE its bytes
 * are forwarded (`onClientFrame` is awaited by the proxy); if recording fails
 * the connection is dropped, so nothing runs unaudited.
 *
 * Server → client: results are matched to statements through a FIFO of pending
 * executions (the protocol answers in request order) and written when each
 * statement completes. Parsing problems on this side only disable result
 * capture — they never interrupt traffic.
 */
export class SessionAuditor {
  private readonly log = new Logger(SessionAuditor.name);
  private pgUser: string | null = null;
  private pgDatabase: string | null = null;
  private readonly stmts = new Map<string, Stmt>();
  private readonly portals = new Map<string, BindMsg>();
  private readonly queue: Pending[] = [];
  private readonly inflight = new Set<Promise<void>>();
  private tapOff = false;
  private batch: Batch = newBatch();
  /** Write statements of this connection need approval (decided from the login user). */
  private approvalRequired = false;
  private approvedUntil = 0;
  private application: string | null = null;
  private readonly abort = new AbortController();

  constructor(
    private readonly audit: AuditDbService,
    private readonly cfg: GatewayConfig,
    private readonly session: RowRef,
    private readonly cn: string,
    private readonly serial: string,
    private readonly approvals: ApprovalGate | null = null,
  ) {}

  // ---- client → server --------------------------------------------------------

  async onClientFrame(f: Frame): Promise<void> {
    switch (f.type) {
      case '':
        this.onStartup(f);
        return;
      case 'Q': {
        const end = f.body.indexOf(0);
        const stop = end === -1 ? f.body.length : end;
        const sql = utf8Capped(f.body, 0, stop, this.cfg.auditSqlMaxBytes);
        const cls = this.approvalRequired ? await classifyStatement(f.body.toString('utf8', 0, stop)) : null;
        await this.begin('simple', sql.text, sql.truncated, null, false, [], cls);
        return;
      }
      case 'P': {
        const p = parseParse(f.body, this.cfg.auditSqlMaxBytes);
        if (p) {
          const stmt: Stmt = { sql: p.query, truncated: p.truncated };
          if (this.approvalRequired) {
            const full = parseParse(f.body, FULL_SQL_BYTES);
            stmt.cls = full && !full.truncated ? await classifyStatement(full.query) : UNKNOWN_WRITE;
          }
          remember(this.stmts, p.name, stmt);
          this.batch.sql = stmt;
          this.batch.params = null;
        }
        return;
      }
      case 'B': {
        const b = parseBind(f.body, this.cfg.auditParamsMaxBytes);
        if (b) {
          remember(this.portals, b.portal, b);
          this.batch.sql = this.stmts.get(b.statement) ?? this.batch.sql;
          this.batch.params = b.params;
          this.batch.paramsTruncated = b.paramsTruncated;
        }
        return;
      }
      case 'C': {
        const c = parseClose(f.body);
        if (c?.kind === 'S') this.stmts.delete(c.name);
        else if (c?.kind === 'P') this.portals.delete(c.name);
        return;
      }
      case 'E': {
        const name = parseExecute(f.body) ?? '';
        const portal = this.portals.get(name);
        const stmt = portal ? this.stmts.get(portal.statement) : undefined;
        this.batch.execs++;
        await this.begin(
          'extended',
          stmt?.sql ?? `<unparsed statement for portal "${name}">`,
          stmt?.truncated ?? false,
          portal?.params ?? null,
          portal?.paramsTruncated ?? false,
          portal?.resultFormats ?? [],
          this.approvalRequired ? (stmt?.cls ?? UNKNOWN_WRITE) : null,
        );
        return;
      }
      case 'F': {
        const oid = f.body.length >= 4 ? f.body.readUInt32BE(0) : 0;
        await this.begin(
          'function',
          `<FunctionCall oid=${oid}>`,
          false,
          null,
          false,
          [],
          this.approvalRequired ? { kind: 'write', reason: 'FunctionCall' } : null,
        );
        return;
      }
      case 'S':
        this.queue.push({ kind: 'sync', tags: [], batch: this.batch });
        this.batch = newBatch();
        return;
      default:
        return; // D H X d c f p … : forwarded, nothing to record
    }
  }

  private onStartup(f: Frame): void {
    const info = parseStartup(f.body);
    if (!info || info.protocol !== 196608) return;
    this.pgUser = info.params.user ?? null;
    this.pgDatabase = info.params.database ?? this.pgUser;
    this.application = info.params.application_name ?? null;
    this.approvalRequired =
      this.approvals !== null && this.pgUser !== null && this.cfg.approvalPgUsers.includes(this.pgUser);
    this.audit
      .setSessionStartup(this.session, {
        user: this.pgUser,
        database: this.pgDatabase,
        application: info.params.application_name ?? null,
      })
      .catch((e) => this.log.warn(`session startup update failed: ${errMsg(e)}`));
  }

  private async begin(
    kind: 'simple' | 'extended' | 'function',
    sql: string,
    sqlTruncated: boolean,
    params: ReadonlyArray<string | null> | null,
    paramsTruncated: boolean,
    resultFormats: readonly number[],
    cls: StatementClass | null = null,
  ): Promise<void> {
    // With approval on, anything that is not positively a read waits for a human.
    const gated = this.approvalRequired && (cls === null || cls.kind === 'write');
    const inWindow = gated && Date.now() < this.approvedUntil;
    const record = async (initial: 'running' | 'pending', approval: 'session' | null): Promise<RowRef> => {
      try {
        return await this.audit.beginEvent({
          sessionId: this.session.id,
          cn: this.cn,
          certSerial: this.serial,
          pgUser: this.pgUser,
          pgDatabase: this.pgDatabase,
          kind,
          sql,
          sqlTruncated,
          params,
          paramsTruncated,
          initial,
          approval,
        });
      } catch (err) {
        throw new AuditUnavailableError(`could not record statement: ${errMsg(err)}`);
      }
    };
    const enqueue = (ref: RowRef) =>
      this.queue.push({
        kind: kind === 'extended' ? 'exec' : 'simple',
        ref,
        capture: new ResultCapture(this.cfg.auditResultMaxBytes, resultFormats),
        tags: [],
      });

    if (!gated) {
      enqueue(await record('running', null));
      return;
    }
    // Fail closed: approval is required but there is nobody to ask.
    if (!this.approvals) throw new ApprovalDeniedError('unavailable');
    const request = {
      cn: this.cn,
      pgUser: this.pgUser,
      pgDatabase: this.pgDatabase,
      application: this.application,
      sql,
      paramCount: params?.length ?? 0,
      reason: cls?.reason ?? UNKNOWN_WRITE.reason,
    };

    if (inWindow) {
      // Already approved for this connection: no new decision, but every write is
      // still reported to the group BEFORE it runs. Reported-or-refused.
      const ref = await record('running', 'session');
      const delivered = await this.approvals.report({ ...request, eventId: ref.id }, this.approvedUntil - Date.now());
      if (!delivered) {
        await this.audit
          .resolveApproval(ref, 'unavailable', null)
          .catch((e) => this.log.error(`could not record refusal of event ${ref.id}: ${errMsg(e)}`));
        throw new ApprovalDeniedError('unavailable');
      }
      enqueue(ref);
      return;
    }

    // Write under approval: record it as pending FIRST (so even a refused or
    // abandoned attempt is on file), then wait for a human decision.
    const ref = await record('pending', null);
    const decision = await this.approvals.request({ ...request, eventId: ref.id }, this.abort.signal);

    if (decision.outcome === 'approved' || decision.outcome === 'session') {
      try {
        await this.audit.resolveApproval(ref, decision.outcome, decision.by);
      } catch (err) {
        throw new AuditUnavailableError(`could not record approval: ${errMsg(err)}`);
      }
      if (decision.outcome === 'session') this.approvedUntil = Date.now() + this.approvals.sessionWindowMs;
      enqueue(ref);
      return;
    }
    await this.audit
      .resolveApproval(ref, decision.outcome, decision.by ?? null)
      .catch((e) => this.log.error(`could not record refusal of event ${ref.id}: ${errMsg(e)}`));
    throw new ApprovalDeniedError(decision.outcome);
  }

  // ---- server → client --------------------------------------------------------

  onServerFrame(f: Frame): void {
    if (this.tapOff) return;
    try {
      this.tap(f);
    } catch (err) {
      this.tapOff = true;
      this.log.warn(`result capture disabled for this connection: ${errMsg(err)}`);
    }
  }

  private current(): Pending | undefined {
    const head = this.queue[0];
    return head && head.kind !== 'sync' ? head : undefined;
  }

  private tap(f: Frame): void {
    switch (f.type) {
      case 'T': {
        const cols = parseRowDescription(f.body);
        const cur = this.current();
        if (cols && cur?.capture) cur.capture.startSet(cols);
        return;
      }
      case 'D':
        this.current()?.capture?.addRow(f.body);
        return;
      case 'd': // COPY ... TO STDOUT
        this.current()?.capture?.addCopyData(f.body);
        return;
      case 'C': {
        const cur = this.current();
        if (!cur) return;
        const tag = parseCommandTag(f.body) ?? '';
        cur.capture?.complete(tag);
        cur.tags.push(tag);
        if (cur.kind === 'exec') this.complete('ok');
        return;
      }
      case 'I': // EmptyQueryResponse
      case 's': // PortalSuspended
        if (this.current()?.kind === 'exec') this.complete('ok');
        return;
      case 'E': {
        const err = parseErrorResponse(f.body);
        const cur = this.current();
        if (!cur) {
          // Error for a prepare/bind that has no Execute in flight: remember it on
          // the batch's Sync marker so a failed attempt is not lost.
          const marker = this.queue.find((p) => p.kind === 'sync');
          if (marker) marker.error ??= err;
          return;
        }
        cur.error = err;
        if (cur.kind === 'exec') {
          this.complete('error');
          // The server skips everything up to the next Sync after an error.
          while (this.current()?.kind === 'exec') this.complete('aborted');
        }
        return; // simple queries finish at ReadyForQuery
      }
      case 'Z': {
        const head = this.queue[0];
        if (!head) return;
        if (head.kind === 'simple') {
          this.complete(head.error ? 'error' : 'ok');
          return;
        }
        const sync = this.queue.findIndex((p) => p.kind === 'sync');
        if (sync === -1) return;
        for (let i = 0; i < sync; i++) this.complete('aborted');
        const marker = this.queue.shift(); // the sync marker
        if (marker?.error && marker.batch && marker.batch.execs === 0 && marker.batch.sql) {
          this.recordRejected(marker.batch, marker.error);
        }
        return;
      }
      default:
        return;
    }
  }

  /** Finish the head-of-queue statement and drop it. */
  private complete(status: EventStatus): void {
    const item = this.queue.shift();
    if (item) this.persist(item, status);
  }

  private persist(item: Pending, status: EventStatus): void {
    if (!item.ref || !item.capture) return;
    const counts = item.tags.map(tagRowCount).filter((n): n is number => n !== null);
    const finish: EventFinish = {
      status,
      commandTags: item.tags,
      rowCount: counts.length ? counts.reduce((a, b) => a + b, 0) : item.capture.totalRows,
      result: item.capture.toJson(),
      resultBytes: item.capture.bytes,
      resultTruncated: item.capture.truncated,
      errorCode: item.error?.code ?? null,
      errorMessage: item.error?.message ?? null,
    };
    const p: Promise<void> = this.audit
      .finishEvent(item.ref, finish)
      .catch((e) => this.log.error(`could not finalise audit event ${item.ref?.id}: ${errMsg(e)}`))
      .finally(() => this.inflight.delete(p));
    this.inflight.add(p);
  }

  /**
   * A prepare/bind failed and nothing was executed (e.g. probing for tables via
   * Parse errors). The statement never ran, so this is not on the fail-closed
   * path — but the attempt is still worth keeping.
   */
  private recordRejected(batch: Batch, err: PgError): void {
    const sql = batch.sql;
    if (!sql) return;
    const p: Promise<void> = (async () => {
      const ref = await this.audit.beginEvent({
        sessionId: this.session.id,
        cn: this.cn,
        certSerial: this.serial,
        pgUser: this.pgUser,
        pgDatabase: this.pgDatabase,
        kind: 'extended',
        sql: sql.sql,
        sqlTruncated: sql.truncated,
        params: batch.params,
        paramsTruncated: batch.paramsTruncated,
      });
      await this.audit.finishEvent(ref, {
        status: 'error',
        commandTags: [],
        rowCount: 0,
        result: null,
        resultBytes: 0,
        resultTruncated: false,
        errorCode: err.code,
        errorMessage: err.message,
      });
    })()
      .catch((e) => this.log.error(`could not record rejected statement: ${errMsg(e)}`))
      .finally(() => this.inflight.delete(p));
    this.inflight.add(p);
  }

  /** Connection is gone: keep partial results of unfinished statements, then flush. */
  async shutdown(): Promise<void> {
    this.abort.abort(); // withdraws any approval request still waiting for a decision
    for (const item of this.queue.splice(0)) {
      if (item.kind !== 'sync') this.persist(item, 'interrupted');
    }
    await Promise.allSettled([...this.inflight]);
  }
}

function remember<V>(map: Map<string, V>, key: string, value: V): void {
  if (!map.has(key) && map.size >= MAX_TRACKED) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(key, value);
}

function errMsg(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
