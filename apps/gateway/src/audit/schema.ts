/**
 * The gateway's own audit / certificate-registry database.
 *
 * The schema itself is versioned and applied by Prisma Migrate (see
 * `apps/gateway/prisma`, run by `scripts/db-migrate.mjs` before startup).
 * What stays in code is the runtime partition lifecycle: three tables are
 * partitioned by month and retention is enforced by dropping whole partitions
 * (see AuditDbService.maintainPartitions).
 */

/** Tables partitioned by month on their time column. Names are constants (never user input). */
export const PARTITIONED_TABLES = [
  { table: 'gw_event', column: 'ts' },
  { table: 'gw_session', column: 'opened_at' },
  { table: 'gw_access', column: 'ts' },
] as const;

export type PartitionedTable = (typeof PARTITIONED_TABLES)[number]['table'];
