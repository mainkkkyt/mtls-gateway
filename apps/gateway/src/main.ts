import { Logger } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';

import { AppModule } from './app/app.module';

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

bootstrap().catch((err) => {
  Logger.error(err instanceof Error ? err.message : String(err), 'Bootstrap');
  process.exit(1);
});
