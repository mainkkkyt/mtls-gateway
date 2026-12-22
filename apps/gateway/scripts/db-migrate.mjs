#!/usr/bin/env node
/**
 * Apply the audit-database migrations (Prisma) before the gateway starts.
 *
 *   node scripts/db-migrate.mjs
 *
 * Needs AUDIT_DATABASE_URL. Safe to run on every start / by several replicas
 * (Prisma serialises concurrent runs with an advisory lock).
 *
 * One-time adoption: databases created by the gateway's earlier built-in
 * migration already contain the baseline schema but have no
 * `_prisma_migrations` table, and `prisma migrate deploy` refuses non-empty
 * databases (P3005). Such a database is first marked as having applied the
 * baseline migration, then migrated normally.
 */
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import pg from 'pg';

const BASELINE = '20261222000000_init';
const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const prisma = join(root, 'node_modules', '.bin', 'prisma');

const url = process.env.AUDIT_DATABASE_URL;
if (!url) {
  console.error('db-migrate: AUDIT_DATABASE_URL is not set');
  process.exit(1);
}
if (!existsSync(prisma)) {
  console.error('db-migrate: prisma CLI not found; run `pnpm install` first');
  process.exit(1);
}

function run(args) {
  const res = spawnSync(prisma, args, { cwd: root, stdio: 'inherit', env: process.env });
  if (res.status !== 0) {
    console.error(`db-migrate: "prisma ${args.join(' ')}" failed (exit ${res.status ?? res.signal})`);
    process.exit(res.status ?? 1);
  }
}

async function isLegacyDatabase() {
  const client = new pg.Client({ connectionString: url, connectionTimeoutMillis: 10_000 });
  await client.connect();
  try {
    const { rows } = await client.query(
      `SELECT to_regclass('public._prisma_migrations') IS NOT NULL AS managed,
              to_regclass('public.gw_cert') IS NOT NULL AS has_schema`,
    );
    return !rows[0].managed && rows[0].has_schema;
  } finally {
    await client.end();
  }
}

if (await isLegacyDatabase()) {
  console.log(`db-migrate: existing schema without migration history, baselining ${BASELINE}`);
  run(['migrate', 'resolve', '--applied', BASELINE]);
}
run(['migrate', 'deploy']);
