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
ENV NODE_ENV=production
COPY --from=build /app/apps/gateway/dist ./
RUN pnpm install --prod --frozen-lockfile --ignore-workspace
# Railway injects $PORT; the gateway binds it (default 6432 locally).
CMD ["node", "main.js"]
