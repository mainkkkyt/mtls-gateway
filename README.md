# mtls-gateway

TypeScript monorepo (Nx + pnpm) for the **PostgreSQL mTLS gateway** and its
future management UI. The gateway is a TypeScript/NestJS re-implementation of
the original Python `cb-pg-mtls-gateway`: it fronts an internal-only PostgreSQL
over a public TCP endpoint, admitting only holders of a client certificate
signed by a private CA, and forwards to a **read-only** DB role. Every statement
and its result is written to an audit database, and certificates are managed
(registered / revoked) in that database.

## Layout

| Project | Type | Purpose |
|---|---|---|
| `apps/gateway` | NestJS (standalone context) | The raw TCP mTLS proxy. Speaks the Postgres SSL negotiation, terminates mTLS, admits only registered certificates, audits every statement, forwards to the internal PG. Also hosts the admin CLI (`node main.js cert|audit ...`). No HTTP. |
| `apps/api` | NestJS (HTTP) | Management backend for the UI (list/issue/revoke CNs, audit) — scaffold, to be built out. |
| `apps/web` | React + Vite | Admin UI — scaffold, to be built out. |
| `packages/shared` | TS library | Shared types/DTOs between `api` and `web`. |

## Gateway request flow

```
psql "sslmode=verify-full host=<proxy> port=<port>
      sslrootcert=ca.crt sslcert=<cn>.crt sslkey=<cn>.key ..."
  → reply 'S' to the Postgres SSLRequest
  → terminate TLS, REQUIRE a client cert signed by our CA        (tls.Server verifies)
  → admit only if the cert fingerprint is ACTIVE in gw_cert       (else drop + log)
  → refuse everything while the audit DB is unavailable           (fail closed)
  → per statement:  write audit row  →  forward to PG  →  record the result
```

The CA **private** key never lives in the gateway — only the CA certificate (to
verify clients) and the gateway's own server keypair, all passed base64 via env.

## Audit

The gateway needs its **own** Postgres (`AUDIT_DATABASE_URL`) — never the proxied
database. Tables are created and migrated automatically at startup.

| Table | Content | Retention |
|---|---|---|
| `gw_event` | one row per statement: who (CN + cert serial), PG user/db, SQL, bound parameters, status, command tags, row count, **returned data** (capped, see `AUDIT_RESULT_MAX_BYTES`), error, duration | monthly partitions |
| `gw_session` | one row per connection: CN, cert, PG user/db/application, close reason | monthly partitions |
| `gw_access` | denied attempts with a valid CA-signed but unregistered/revoked cert; live connections cut by a revocation | monthly partitions |
| `gw_cert` | certificate registry (see below) | kept |

* **Audit before execute**: a statement is forwarded only after its `gw_event`
  row is committed. If the audit DB cannot be written (down *or* hung — 5 s
  timeout) the connection is dropped and nothing unaudited reaches Postgres;
  new connections are refused until it recovers (no restart needed).
* **Results** are captured as the server streams them and written when the
  statement completes. Anything beyond `AUDIT_RESULT_MAX_BYTES` is dropped and
  `result_truncated` is set. Statements cut short by a disconnect or revocation
  are stored as `interrupted` with whatever was received.
* **Failed prepares** (Parse/Bind errors with no Execute) are recorded too.
* **Retention** (`AUDIT_RETENTION_MONTHS`, default 3): month partitions are
  created ahead of time and dropped once the whole month is older than the
  window; the boundary month is trimmed row-by-row so "older than 3 months" is
  literal. Only partitions named `gw_*_YYYY_MM` are ever touched.
* **Sensitivity**: the audit DB holds copies of production query results and
  parameters. Protect it like the production database itself.

## Write approval (Telegram)

Optional second gate for connections that are allowed to write. When
`APPROVAL_PG_USERS` lists a PostgreSQL role (e.g. a read-write role), every
statement of a connection logging in as that role that is **not provably
read-only** is held in the gateway, posted to a Telegram group with
**Approve / Deny / Approve for this connection (N min)** buttons, and forwarded
only after an authorised approver presses a button.

* **What counts as a write**: allow-list based, from the real PostgreSQL parse
  tree (`libpg-query`). Only `SELECT` (without `FOR UPDATE`, `INTO`, a
  data-modifying CTE or a state-changing built-in such as `nextval`), `SHOW`,
  transaction control, plain `EXPLAIN`, plain `SET`, cursors and `COPY … TO STDOUT`
  skip approval. Everything else needs it: DML, DDL, `CREATE/ALTER FUNCTION`,
  `DO`, `CALL`, `EXECUTE`, `COPY FROM`, `LOCK`, unknown or unparseable text.
  Known limit: a `SELECT` calling a user-defined function that writes looks like
  a read. Don't give the role `CREATE` on schemas, and don't let other roles
  `SET ROLE` into the read-write role (the check is by login user).
* **Approval window**: "Approve for this connection" opens a window
  (`APPROVAL_SESSION_MINUTES`). Writes inside it need no new decision, but each
  one is still posted to the group as a report (no buttons, silent) *before* it
  runs. If the report cannot be delivered the statement is refused. Reads are
  never reported. Telegram throttles a group to roughly 20 messages a minute, so
  a burst of single-statement writes in a window may be refused.
* **Fail closed**: deny, timeout (`APPROVAL_TIMEOUT_SECONDS`), Telegram errors, or
  the client disconnecting all mean the statement is **not** executed and the
  connection is closed with a clear error. Nothing is forwarded before approval.
* **Audit**: the statement is recorded as `pending` before the request is
  sent; the decision, approver (Telegram id) and time are stored on the event
  (`approval`, `approved_by`, `approved_at`; refused ones end as `denied`).
* **What Telegram sees**: SQL text (truncated), requester CN, DB user/database,
  statement type and the *number* of parameters — never parameter values or
  results.
* **Approvers**: Telegram user ids listed in `TELEGRAM_APPROVER_IDS`, or with
  `TELEGRAM_APPROVER_IDS=*` any *current member* of `TELEGRAM_APPROVAL_CHAT_ID`
  (checked live with `getChatMember`; bots and lookup failures never count — so
  whoever can add people to the group controls who can approve). Buttons only
  work in that chat; each request is single-use. Needs a bot
  (BotFather) in the group; the gateway long-polls the Bot API, no public
  endpoint. Run a single gateway replica per bot (one `getUpdates` consumer).

## Certificates

Certificates are *issued offline* (the CA private key never touches the gateway)
and *registered* in `gw_cert`; admission is by certificate fingerprint, so an
unregistered cert signed by our CA is refused and revoking one cert never
affects a renewed cert with the same CN.

```bash
# inside the gateway container (e.g. `railway ssh ... sh -lc 'cd /app && node main.js ...'`)
node main.js cert add    --pem-b64 "$(base64 -w0 alice.crt)" --note "Alice" --issued-by me
node main.js cert list   [--all]
node main.js cert revoke --serial <hex> | --cn <name>  [--reason "..."] [--by me]
node main.js audit tail  [--cn <name>] [--limit 20]
node main.js audit show  --id <event id>
```

`cert add` only accepts certificates signed by the configured CA and carrying
`extendedKeyUsage=clientAuth`. Registry changes are pushed to running gateways
with `LISTEN/NOTIFY` (poll fallback every `REGISTRY_REFRESH_MS`): a new cert works
within a second, and **revoking a cert immediately cuts its live connections**.
No redeploy is involved.

## Develop

```bash
pnpm install
pnpm nx serve gateway     # run the proxy (needs env, see apps/gateway/.env.example)
pnpm nx serve api         # run the management API
pnpm nx serve web         # run the admin UI (Vite dev server)
pnpm nx run-many -t build # build everything
pnpm nx typecheck gateway # type-check
```

Gateway env vars: see [`apps/gateway/.env.example`](apps/gateway/.env.example).

## Deploy (gateway)

Built as a Docker image (Railway injects `$PORT`), context = repo root:

```bash
docker build -f apps/gateway/Dockerfile -t mtls-gateway .
```

The image builds with Nx, then ships the pruned self-contained
`apps/gateway/dist` plus the Prisma migrations. Its start command is
`node scripts/db-migrate.mjs && exec node main.js`: pending audit-database
migrations are applied first (and a failed migration stops the container before
the gateway serves anything).

## Database migrations (Prisma)

The audit / certificate-registry schema is versioned with
[Prisma Migrate](https://www.prisma.io/docs/orm/prisma-migrate) in
`apps/gateway/prisma/` (Prisma is used for migrations only; the gateway talks to
the database through `pg`). `schema.prisma` mirrors the tables for drift
detection; partitioning, identity columns, CHECK constraints and the trigger live
in the raw SQL of each migration.

```bash
# needs AUDIT_DATABASE_URL
pnpm nx run gateway:migrate        # apply pending migrations (what the container runs)
pnpm nx run gateway:migrate-diff   # fail if the database drifted from schema.prisma
```

Add a change by creating a new folder under `apps/gateway/prisma/migrations/`
(`<timestamp>_<name>/migration.sql`, hand-written SQL, reviewed in the PR) —
or `pnpm exec prisma migrate dev --create-only --name <name>` from
`apps/gateway` against a throw-away database and edit the generated SQL. Never
edit a migration that has been deployed.

* The gateway no longer creates tables itself: it refuses to start if the
  database was never migrated or a migration is unfinished.
* A database created by the earlier built-in migration (tables present, no
  migration history) is adopted automatically on the first run: the baseline
  migration is marked as applied, then normal migrations continue.
* Monthly partitions are **not** part of migrations — the gateway creates and
  drops them at runtime to enforce retention.
