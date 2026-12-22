import { X509Certificate } from 'node:crypto';
import pg from 'pg';

import { loadCliConfig } from '../config';

const CLIENT_AUTH_OID = '1.3.6.1.5.5.7.3.2';

const USAGE = `usage: node main.js <command>

  cert add    (--pem-b64 <base64 PEM> | --pem-stdin) [--note <text>] [--issued-by <who>]
  cert list   [--all]
  cert revoke (--serial <hex> | --cn <name>) [--reason <text>] [--by <who>]
  audit tail  [--cn <name>] [--limit <n>]
  audit show  --id <event id>

Run inside the gateway container (needs AUDIT_DATABASE_URL and CA_CERT_B64).`;

type Args = Record<string, string | true>;

function parseArgs(argv: readonly string[]): { positional: string[]; flags: Args } {
  const positional: string[] = [];
  const flags: Args = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) {
      positional.push(a);
      continue;
    }
    const key = a.slice(2);
    const next = argv[i + 1];
    if (next !== undefined && !next.startsWith('--')) {
      flags[key] = next;
      i++;
    } else {
      flags[key] = true;
    }
  }
  return { positional, flags };
}

function str(flags: Args, key: string): string | undefined {
  const v = flags[key];
  return typeof v === 'string' ? v : undefined;
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

export async function runCli(argv: readonly string[]): Promise<number> {
  const { positional, flags } = parseArgs(argv);
  const [group, action] = positional;
  if (!group || !action) {
    console.error(USAGE);
    return 2;
  }

  const cfg = loadCliConfig();
  const pool = new pg.Pool({
    connectionString: cfg.auditDatabaseUrl,
    max: 2,
    options: '-c timezone=UTC',
  });
  try {
    if (group === 'cert' && action === 'add') return await certAdd(pool, cfg.caCert, flags);
    if (group === 'cert' && action === 'list') return await certList(pool, flags);
    if (group === 'cert' && action === 'revoke') return await certRevoke(pool, flags);
    if (group === 'audit' && action === 'tail') return await auditTail(pool, flags);
    if (group === 'audit' && action === 'show') return await auditShow(pool, flags);
    console.error(USAGE);
    return 2;
  } catch (err) {
    console.error(`error: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  } finally {
    await pool.end().catch(() => undefined);
  }
}

async function certAdd(pool: pg.Pool, caPem: Buffer, flags: Args): Promise<number> {
  const b64 = str(flags, 'pem-b64');
  const pem = b64
    ? Buffer.from(b64, 'base64').toString('utf8')
    : flags['pem-stdin']
      ? await readStdin()
      : null;
  if (!pem) {
    console.error('error: provide --pem-b64 <base64> or --pem-stdin');
    return 2;
  }

  const cert = new X509Certificate(pem);
  const ca = new X509Certificate(caPem);

  // Only ever register certificates our CA actually signed, for client auth.
  if (!cert.checkIssued(ca) || !cert.verify(ca.publicKey)) {
    console.error('error: certificate was not signed by the configured CA — refusing to register');
    return 1;
  }
  if (!cert.keyUsage?.includes(CLIENT_AUTH_OID)) {
    console.error('error: certificate lacks extendedKeyUsage=clientAuth — refusing to register');
    return 1;
  }
  const notAfter = new Date(cert.validTo);
  if (notAfter.getTime() <= Date.now()) {
    console.error(`error: certificate already expired (${cert.validTo})`);
    return 1;
  }
  const cn = /^CN=(.+)$/m.exec(cert.subject)?.[1];
  if (!cn) {
    console.error('error: certificate subject has no CN');
    return 1;
  }

  const { rowCount } = await pool.query(
    `INSERT INTO gw_cert
       (serial, fingerprint256, cn, subject, issuer, not_before, not_after, pem, note, issued_by)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
     ON CONFLICT DO NOTHING`,
    [
      cert.serialNumber,
      cert.fingerprint256,
      cn,
      cert.subject.replaceAll('\n', ', '),
      cert.issuer.replaceAll('\n', ', '),
      new Date(cert.validFrom),
      notAfter,
      cert.toString(),
      str(flags, 'note') ?? null,
      str(flags, 'issued-by') ?? null,
    ],
  );
  if (rowCount === 0) {
    console.error(`error: serial ${cert.serialNumber} (or its fingerprint) is already registered`);
    return 1;
  }
  console.log(`registered cn=${cn} serial=${cert.serialNumber} not_after=${notAfter.toISOString()}`);
  return 0;
}

async function certList(pool: pg.Pool, flags: Args): Promise<number> {
  const { rows } = await pool.query(
    `SELECT serial, cn, status, not_after, revoked_at, revoked_reason, note
       FROM gw_cert
      ${flags['all'] ? '' : "WHERE status = 'active'"}
      ORDER BY created_at`,
  );
  if (rows.length === 0) {
    console.log('(no certificates)');
    return 0;
  }
  for (const r of rows) {
    console.log(
      [
        r.status.padEnd(7),
        String(r.cn).padEnd(28),
        `serial=${r.serial}`,
        `not_after=${new Date(r.not_after).toISOString().slice(0, 10)}`,
        r.revoked_at ? `revoked=${new Date(r.revoked_at).toISOString()} (${r.revoked_reason ?? '-'})` : '',
        r.note ? `note=${r.note}` : '',
      ]
        .filter(Boolean)
        .join('  '),
    );
  }
  return 0;
}

async function certRevoke(pool: pg.Pool, flags: Args): Promise<number> {
  const serial = str(flags, 'serial');
  const cn = str(flags, 'cn');
  if (!serial && !cn) {
    console.error('error: provide --serial <hex> or --cn <name>');
    return 2;
  }
  const { rows } = await pool.query<{ cn: string; serial: string }>(
    `UPDATE gw_cert
        SET status = 'revoked', revoked_at = now(), revoked_reason = $3, revoked_by = $4
      WHERE status = 'active' AND (($1::text IS NOT NULL AND serial = $1) OR ($2::text IS NOT NULL AND cn = $2))
      RETURNING cn, serial`,
    [serial ?? null, cn ?? null, str(flags, 'reason') ?? null, str(flags, 'by') ?? null],
  );
  if (rows.length === 0) {
    console.error('error: no active certificate matched');
    return 1;
  }
  for (const r of rows) console.log(`revoked cn=${r.cn} serial=${r.serial}`);
  console.log('live connections of these certificates are cut by the running gateway within seconds');
  return 0;
}

async function auditTail(pool: pg.Pool, flags: Args): Promise<number> {
  const limit = Math.min(Number(str(flags, 'limit') ?? 20) || 20, 200);
  const cn = str(flags, 'cn') ?? null;
  const { rows } = await pool.query(
    `SELECT id, ts, cn, status, approval, approved_by, row_count, duration_ms, left(replace(sql, E'\\n', ' '), 100) AS sql
       FROM gw_event
      WHERE ($1::text IS NULL OR cn = $1)
      ORDER BY ts DESC, id DESC
      LIMIT $2`,
    [cn, limit],
  );
  for (const r of rows.reverse()) {
    console.log(
      `#${r.id} ${new Date(r.ts).toISOString()} ${String(r.cn).padEnd(22)} ` +
        `${String(r.status).padEnd(11)} rows=${r.row_count ?? '-'} ${r.duration_ms ?? '-'}ms  ` +
        `${r.approval ? `[approval:${r.approval}${r.approved_by ? ` by ${r.approved_by}` : ''}] ` : ''}${r.sql}`,
    );
  }
  return 0;
}

async function auditShow(pool: pg.Pool, flags: Args): Promise<number> {
  const id = str(flags, 'id');
  if (!id || !/^\d+$/.test(id)) {
    console.error('error: provide --id <numeric event id>');
    return 2;
  }
  const { rows } = await pool.query(`SELECT * FROM gw_event WHERE id = $1 ORDER BY ts DESC LIMIT 1`, [id]);
  if (rows.length === 0) {
    console.error('error: event not found (it may have aged out)');
    return 1;
  }
  console.log(JSON.stringify(rows[0], null, 2));
  return 0;
}
