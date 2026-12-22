# mtls-gateway

TypeScript monorepo (Nx + pnpm) for the **PostgreSQL mTLS gateway** and its
future management UI. The gateway is a TypeScript/NestJS re-implementation of
the original Python `cb-pg-mtls-gateway`: it fronts an internal-only PostgreSQL
over a public TCP endpoint, admitting only holders of a client certificate
signed by a private CA (access keyed on the cert **CN**, not source IP), and
forwards to a **read-only** DB role.

## Layout

| Project | Type | Purpose |
|---|---|---|
| `apps/gateway` | NestJS (standalone context) | The raw TCP mTLS proxy. Speaks the Postgres SSL negotiation, terminates mTLS, enforces the CN allowlist, pipes to the internal PG. No HTTP. |
| `apps/api` | NestJS (HTTP) | Management backend for the UI (list/issue/revoke CNs, audit) — scaffold, to be built out. |
| `apps/web` | React + Vite | Admin UI — scaffold, to be built out. |
| `packages/shared` | TS library | Shared types/DTOs between `api` and `web`. |

## Gateway request flow

```
psql "sslmode=verify-full host=<proxy> port=<port>
      sslrootcert=ca.crt sslcert=<cn>.crt sslkey=<cn>.key ..."
  → reply 'S' to the Postgres SSLRequest
  → terminate TLS, REQUIRE a client cert signed by our CA   (tls.Server verifies)
  → allow only if cert CN ∈ ALLOWED_CNS                     (else drop + log)
  → forward to UPSTREAM_HOST:UPSTREAM_PORT (internal PG, read-only role)
```

Connection audit (`listening` / `open` / `reject` / `deny` / `close`, with CN
and duration) is logged to stdout. The CA **private** key never lives in the
gateway — only the CA certificate (to verify clients) and the gateway's own
server keypair, all passed base64 via env.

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
`apps/gateway/dist` (standalone `node main.js`).
