import { loadModule, parseSync } from 'libpg-query';

/**
 * Decides whether a SQL string may run without human approval.
 *
 * Allow-list design: only statements that are positively recognised as
 * read-only (or pure session/transaction control) are `read`. Everything else —
 * DDL, DML, CREATE/ALTER FUNCTION, DO, CALL, EXECUTE, COPY FROM, LOCK, VACUUM,
 * unknown statements and anything that fails to parse — is `write`, i.e. needs
 * approval. The parse tree is scanned in depth so a data-modifying CTE hidden
 * under a top-level SELECT is still caught.
 *
 * Known limit: a SELECT that calls a user-defined VOLATILE function which writes
 * looks like a read. The built-in functions below that change state are listed
 * explicitly; user-defined ones cannot be judged from the text.
 */
export interface StatementClass {
  readonly kind: 'read' | 'write';
  /** Short human-readable reason / statement kinds, e.g. "UpdateStmt". */
  readonly reason: string;
}

/** Above this size we do not even try to parse: treat as write. */
const MAX_SQL_CHARS = 1_000_000;

/** Built-ins that modify state although they are invoked from a SELECT. */
const SIDE_EFFECT_FUNCTIONS =
  /^(nextval|setval|set_config|pg_notify|pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_rotate_logfile|pg_switch_wal|pg_create_restore_point|lo_[a-z_]+|lowrite|pg_advisory_[a-z_]+|dblink_exec|dblink_send_query)$/;

const WRITE_NODES = new Set(['InsertStmt', 'UpdateStmt', 'DeleteStmt', 'MergeStmt']);

const READ_ONLY_TRANSACTION_KINDS = new Set([
  'TRANS_STMT_BEGIN',
  'TRANS_STMT_START',
  'TRANS_STMT_COMMIT',
  'TRANS_STMT_ROLLBACK',
  'TRANS_STMT_SAVEPOINT',
  'TRANS_STMT_RELEASE',
  'TRANS_STMT_ROLLBACK_TO',
]);

/** Statement types that never change data or privileges by themselves. */
const SAFE_TOP_LEVEL = new Set([
  'VariableShowStmt',
  'DeallocateStmt',
  'DiscardStmt',
  'ClosePortalStmt',
  'FetchStmt',
  'ListenStmt',
  'UnlistenStmt',
  'PrepareStmt', // only prepares; running it needs EXECUTE, which is gated
]);

let loaded: Promise<void> | undefined;

type Node = Record<string, unknown>;

const isNode = (v: unknown): v is Node => typeof v === 'object' && v !== null && !Array.isArray(v);

export async function classifyStatement(sql: string): Promise<StatementClass> {
  if (sql.length > MAX_SQL_CHARS) return { kind: 'write', reason: 'statement too large to analyse' };
  if (sql.trim() === '') return { kind: 'read', reason: 'empty' }; // EmptyQueryResponse, runs nothing
  try {
    await (loaded ??= loadModule());
    const tree = parseSync(sql) as unknown as { stmts?: Array<{ stmt?: Node }> };
    const stmts = tree.stmts ?? [];
    const kinds: string[] = [];
    let write: string | null = null;
    for (const s of stmts) {
      const stmt = s.stmt;
      if (!isNode(stmt)) {
        write ??= 'unrecognised statement';
        continue;
      }
      const type = Object.keys(stmt)[0];
      kinds.push(type);
      write ??= writeReason(type, stmt[type]);
    }
    if (write) return { kind: 'write', reason: write };
    return { kind: 'read', reason: kinds.join(', ') || 'empty' };
  } catch {
    // Cannot be analysed (syntax error, parser failure): never wave it through.
    return { kind: 'write', reason: 'could not be parsed' };
  }
}

/** `null` = safe to run without approval; otherwise why approval is needed. */
function writeReason(type: string, body: unknown): string | null {
  const node = isNode(body) ? body : {};
  switch (type) {
    case 'SelectStmt':
      return containsWrite(node);
    case 'TransactionStmt':
      return READ_ONLY_TRANSACTION_KINDS.has(String(node.kind)) ? null : `${type} (${String(node.kind)})`;
    case 'VariableSetStmt': {
      const name = String(node.name ?? '').toLowerCase();
      return name === 'role' || name === 'session_authorization' ? `SET ${name}` : null;
    }
    case 'ExplainStmt': {
      const analyze = Array.isArray(node.options) && node.options.some(
        (o) => isNode(o) && isNode(o.DefElem) && String(o.DefElem.defname).toLowerCase() === 'analyze',
      );
      if (!analyze) return null; // plain EXPLAIN does not execute anything
      return innerWriteReason(node.query);
    }
    case 'DeclareCursorStmt':
      return innerWriteReason(node.query);
    case 'CopyStmt':
      // COPY (query) TO STDOUT is a read; FROM, PROGRAM and server-side files are not.
      if (node.is_from || node.is_program || node.filename) return type;
      return innerWriteReason(node.query);
    default:
      return SAFE_TOP_LEVEL.has(type) ? null : type;
  }
}

function innerWriteReason(query: unknown): string | null {
  if (!isNode(query)) return null;
  const type = Object.keys(query)[0];
  return writeReason(type, query[type]);
}

/** Depth-first scan for anything in a SELECT tree that writes or locks. */
function containsWrite(value: unknown): string | null {
  if (Array.isArray(value)) {
    for (const v of value) {
      const r = containsWrite(v);
      if (r) return r;
    }
    return null;
  }
  if (!isNode(value)) return null;
  for (const [key, child] of Object.entries(value)) {
    if (WRITE_NODES.has(key)) return `${key} in query`;
    if (key === 'intoClause' && child) return 'SELECT INTO';
    if (key === 'lockingClause' && Array.isArray(child) && child.length > 0) return 'row locking (FOR UPDATE/SHARE)';
    if (key === 'FuncCall' && isNode(child)) {
      const names = Array.isArray(child.funcname) ? child.funcname : [];
      const last = names.at(-1);
      const name = isNode(last) && isNode(last.String) ? String(last.String.sval ?? '').toLowerCase() : '';
      if (SIDE_EFFECT_FUNCTIONS.test(name)) return `function ${name}()`;
    }
    const r = containsWrite(child);
    if (r) return r;
  }
  return null;
}
