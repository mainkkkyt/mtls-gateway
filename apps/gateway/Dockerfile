# PostgreSQL mTLS gateway — build context is the monorepo root:
#   docker build -f apps/gateway/Dockerfile -t mtls-gateway .
# syntax=docker/dockerfile:1

FROM node:22-slim AS build
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.15.9 --activate
COPY . .
RUN pnpm install --frozen-lockfile
# `prune` leaves a self-contained deployable in apps/gateway/dist
# (main.js + package.json + pruned lockfile + workspace modules).
RUN pnpm nx build gateway && pnpm nx prune gateway

FROM node:22-slim AS runtime
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.15.9 --activate
# Prisma's schema engine needs OpenSSL, which the slim image does not ship.
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
ENV NODE_ENV=production
COPY --from=build /app/apps/gateway/dist ./
RUN pnpm install --prod --frozen-lockfile --ignore-workspace
# Audit-database migrations (Prisma Migrate) run before the gateway starts.
COPY --from=build /app/apps/gateway/prisma ./prisma
COPY --from=build /app/apps/gateway/prisma.config.ts ./prisma.config.ts
COPY --from=build /app/apps/gateway/scripts ./scripts
# Railway injects $PORT; the gateway binds it (default 6432 locally).
# Needs AUDIT_DATABASE_URL: migrate first, refuse to start if that fails.
CMD ["sh", "-c", "node scripts/db-migrate.mjs && exec node main.js"]
