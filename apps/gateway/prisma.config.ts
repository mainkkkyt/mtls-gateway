import { defineConfig, env } from 'prisma/config';

/**
 * Prisma is used for schema migrations only (the gateway talks to the audit
 * database through `pg`). Run from `apps/gateway`:
 *   pnpm exec prisma migrate deploy
 * The connection comes from the same env the gateway uses.
 */
export default defineConfig({
  schema: 'prisma/schema.prisma',
  migrations: { path: 'prisma/migrations' },
  datasource: { url: env('AUDIT_DATABASE_URL') },
});
