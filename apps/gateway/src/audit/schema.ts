/**
 * Schema of the gateway's own audit / certificate-registry database.
 *
 * Three monthly-partitioned tables (retention is enforced by dropping whole
 * partitions, see AuditDbService.maintainPartitions) plus the certificate
 * registry. Everything is idempotent (`IF NOT EXISTS`) and applied at startup
 * under an advisory lock.
 */

/** Tables partitioned by month on their time column. Names are constants (never user input). */
export const PARTITIONED_TABLES = [
  { table: 'gw_event', column: 'ts' },
  { table: 'gw_session', column: 'opened_at' },
  { table: 'gw_access', column: 'ts' },
] as const;

export type PartitionedTable = (typeof PARTITIONED_TABLES)[number]['table'];

/** Arbitrary constant: serialises concurrent migrations. */
export const MIGRATION_LOCK_ID = 727001;

export const MIGRATION_STATEMENTS: readonly string[] = [
  // ---- certificate registry (public material + lifecycle state only) -------
  `CREATE TABLE IF NOT EXISTS gw_cert (
     serial          text PRIMARY KEY,
     fingerprint256  text NOT NULL UNIQUE,
     cn              text NOT NULL,
     subject         text NOT NULL,
     issuer          text NOT NULL,
     not_before      timestamptz NOT NULL,
     not_after       timestamptz NOT NULL,
     pem             text NOT NULL,
     note            text,
     status          text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
     issued_by       text,
     created_at      timestamptz NOT NULL DEFAULT now(),
     revoked_at      timestamptz,
     revoked_reason  text,
     revoked_by      text
   )`,
  `CREATE INDEX IF NOT EXISTS gw_cert_cn_idx ON gw_cert (cn)`,
  // Push registry changes to running gateways so revocation is near-instant.
  `CREATE OR REPLACE FUNCTION gw_cert_notify() RETURNS trigger AS $$
   BEGIN
     PERFORM pg_notify('gw_cert_changed', coalesce(NEW.fingerprint256, OLD.fingerprint256));
     RETURN NULL;
   END
   $$ LANGUAGE plpgsql`,
  `DROP TRIGGER IF EXISTS gw_cert_notify ON gw_cert`,
  `CREATE TRIGGER gw_cert_notify
     AFTER INSERT OR UPDATE OR DELETE ON gw_cert
     FOR EACH ROW EXECUTE FUNCTION gw_cert_notify()`,

  // ---- sessions: one row per authenticated client connection ---------------
  `CREATE TABLE IF NOT EXISTS gw_session (
     id              bigint GENERATED ALWAYS AS IDENTITY,
     opened_at       timestamptz NOT NULL DEFAULT now(),
     closed_at       timestamptz,
     cn              text NOT NULL,
     cert_serial     text NOT NULL,
     cert_fingerprint text NOT NULL,
     edge            text,
     pg_user         text,
     pg_database     text,
     application_name text,
     close_reason    text,
     PRIMARY KEY (id, opened_at)
   ) PARTITION BY RANGE (opened_at)`,
  `CREATE INDEX IF NOT EXISTS gw_session_cn_idx ON gw_session (cn, opened_at)`,

  // ---- events: one row per executed statement ------------------------------
  `CREATE TABLE IF NOT EXISTS gw_event (
     id               bigint GENERATED ALWAYS AS IDENTITY,
     ts               timestamptz NOT NULL DEFAULT now(),
     session_id       bigint NOT NULL,
     cn               text NOT NULL,
     cert_serial      text NOT NULL,
     pg_user          text,
     pg_database      text,
     kind             text NOT NULL,
     sql              text NOT NULL,
     sql_truncated    boolean NOT NULL DEFAULT false,
     params           jsonb,
     params_truncated boolean NOT NULL DEFAULT false,
     status           text NOT NULL DEFAULT 'running'
                      CHECK (status IN ('running', 'ok', 'error', 'aborted', 'interrupted')),
     command_tags     text[],
     row_count        bigint,
     result           jsonb,
     result_bytes     integer,
     result_truncated boolean NOT NULL DEFAULT false,
     error_code       text,
     error_message    text,
     finished_at      timestamptz,
     duration_ms      integer,
     PRIMARY KEY (id, ts)
   ) PARTITION BY RANGE (ts)`,
  `CREATE INDEX IF NOT EXISTS gw_event_cn_idx ON gw_event (cn, ts)`,
  `CREATE INDEX IF NOT EXISTS gw_event_session_idx ON gw_event (session_id, ts)`,

  // ---- access log: connection-level outcomes (open / deny / reject / revoke) -
  `CREATE TABLE IF NOT EXISTS gw_access (
     id              bigint GENERATED ALWAYS AS IDENTITY,
     ts              timestamptz NOT NULL DEFAULT now(),
     kind            text NOT NULL,
     cn              text,
     cert_serial     text,
     edge            text,
     detail          text,
     PRIMARY KEY (id, ts)
   ) PARTITION BY RANGE (ts)`,
  `CREATE INDEX IF NOT EXISTS gw_access_cn_idx ON gw_access (cn, ts)`,
];
