/**
 * Control-plane configuration, read from environment (Railway injects these).
 * Certificate material is passed base64-encoded and decoded into memory — never
 * written to disk, never logged.
 */
export interface GatewayConfig {
  readonly listenPort: number;
  readonly upstreamHost: string;
  readonly upstreamPort: number;
  readonly upstreamTls: boolean;
  /** Allowed client-certificate CNs. Empty ⇒ refuse to start (fail closed). */
  readonly allowedCns: ReadonlySet<string>;
  readonly caCert: Buffer;
  readonly serverCert: Buffer;
  readonly serverKey: Buffer;
}

class ConfigError extends Error {}

function required(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new ConfigError(`missing required env ${name}`);
  }
  return value;
}

function decodeB64(name: string): Buffer {
  return Buffer.from(required(name), 'base64');
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): GatewayConfig {
  const allowedCns = new Set(
    (env.ALLOWED_CNS ?? '')
      .split(',')
      .map((cn) => cn.trim())
      .filter(Boolean),
  );
  if (allowedCns.size === 0) {
    throw new ConfigError(
      'ALLOWED_CNS is empty — refusing to start (fail closed)',
    );
  }

  return {
    listenPort: Number(env.PORT ?? 6432),
    upstreamHost: required('UPSTREAM_HOST'),
    upstreamPort: Number(env.UPSTREAM_PORT ?? 5432),
    upstreamTls: ['1', 'true', 'yes'].includes(
      (env.UPSTREAM_TLS ?? 'false').toLowerCase(),
    ),
    allowedCns,
    caCert: decodeB64('CA_CERT_B64'),
    serverCert: decodeB64('SERVER_CERT_B64'),
    serverKey: decodeB64('SERVER_KEY_B64'),
  };
}

export const GATEWAY_CONFIG = Symbol('GATEWAY_CONFIG');
