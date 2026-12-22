import { Logger } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';

import { AppModule } from './app/app.module';
import { runCli } from './cli/cli';

/**
 * The gateway is a raw TCP (PostgreSQL mTLS) proxy, not an HTTP server, so it
 * runs as a standalone Nest application context: we keep DI, config, logging
 * and lifecycle hooks, but open our own `net` server (see MtlsGatewayService).
 */
async function bootstrap() {
  const app = await NestFactory.createApplicationContext(AppModule, {
    bufferLogs: false,
  });
  app.enableShutdownHooks();

  const shutdown = (signal: string) => {
    Logger.log(`received ${signal}, shutting down`, 'Bootstrap');
    void app.close().then(() => process.exit(0));
  };
  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));
}

// `node main.js cert ...` / `node main.js audit ...` run an admin command
// (inside the container, via `railway ssh`) instead of starting the proxy.
const args = process.argv.slice(2);
if (args[0] === 'cert' || args[0] === 'audit') {
  runCli(args).then(
    (code) => process.exit(code),
    (err) => {
      console.error(err instanceof Error ? err.message : String(err));
      process.exit(1);
    },
  );
} else {
  bootstrap().catch((err) => {
    Logger.error(err instanceof Error ? err.message : String(err), 'Bootstrap');
    process.exit(1);
  });
}
