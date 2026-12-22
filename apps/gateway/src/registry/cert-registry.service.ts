import {
  Inject,
  Injectable,
  Logger,
  OnApplicationShutdown,
  OnModuleInit,
} from '@nestjs/common';
import pg from 'pg';

import { AuditDbService } from '../audit/audit-db.service';
import { GATEWAY_CONFIG, type GatewayConfig } from '../config';

export interface ActiveCert {
  readonly serial: string;
  readonly fingerprint256: string;
  readonly cn: string;
  readonly notAfter: Date;
}

type RevokedHandler = (cert: ActiveCert, reason: 'revoked' | 'expired-or-removed') => void;

const LISTEN_CHANNEL = 'gw_cert_changed';
const RECONNECT_MS = 2_000;

/**
 * In-memory view of the active certificates in `gw_cert`, kept current by
 * LISTEN/NOTIFY (near-instant) with a periodic poll as a safety net.
 *
 * Admission is by certificate fingerprint, not CN: a certificate that the CA
 * signed but nobody registered is refused, and revoking one certificate does
 * not affect a renewed certificate carrying the same CN.
 */
@Injectable()
export class CertRegistryService implements OnModuleInit, OnApplicationShutdown {
  private readonly logger = new Logger(CertRegistryService.name);
  private active = new Map<string, ActiveCert>();
  private lastOkAt = 0;
  private listener?: pg.Client;
  private timers: NodeJS.Timeout[] = [];
  private stopped = false;
  private refreshing: Promise<void> | null = null;
  private refreshAgain = false;
  private readonly handlers: RevokedHandler[] = [];
  private ready?: Promise<void>;

  constructor(
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    private readonly audit: AuditDbService,
  ) {}

  ensureReady(): Promise<void> {
    return (this.ready ??= this.init());
  }

  onModuleInit(): Promise<void> {
    return this.ensureReady();
  }

  private async init(): Promise<void> {
    await this.audit.ensureReady();
    await this.refresh();
    if (this.active.size === 0) {
      // Not fatal (certs can be registered later), but worth shouting about.
      this.logger.warn('certificate registry has no active certificates — every client will be refused');
    }
    await this.startListener();
    const poll = setInterval(() => void this.refresh(), this.config.registryRefreshMs);
    poll.unref();
    this.timers.push(poll);
  }

  async onApplicationShutdown(): Promise<void> {
    this.stopped = true;
    for (const t of this.timers) clearInterval(t);
    await this.listener?.end().catch(() => undefined);
  }

  /** Register a callback fired when a previously-active cert stops being active. */
  onRevoked(handler: RevokedHandler): void {
    this.handlers.push(handler);
  }

  /** True while the registry has been refreshed recently enough to be trusted. */
  isFresh(): boolean {
    return Date.now() - this.lastOkAt < Math.max(this.config.registryRefreshMs * 3, 45_000);
  }

  activeCount(): number {
    return this.active.size;
  }

  lookup(fingerprint256: string | undefined): ActiveCert | undefined {
    if (!fingerprint256) return undefined;
    const cert = this.active.get(normalizeFp(fingerprint256));
    if (!cert || cert.notAfter.getTime() <= Date.now()) return undefined;
    return cert;
  }

  /** Reload from DB (coalesced: concurrent triggers collapse into one extra pass). */
  refresh(): Promise<void> {
    if (this.refreshing) {
      this.refreshAgain = true;
      return this.refreshing;
    }
    this.refreshing = (async () => {
      do {
        this.refreshAgain = false;
        try {
          await this.load();
        } catch (err) {
          this.logger.error(`registry refresh failed: ${errMsg(err)}`);
        }
      } while (this.refreshAgain);
    })().finally(() => {
      this.refreshing = null;
    });
    return this.refreshing;
  }

  private async load(): Promise<void> {
    const { rows } = await this.audit.pool.query<{
      serial: string;
      fingerprint256: string;
      cn: string;
      not_after: Date;
    }>(
      `SELECT serial, fingerprint256, cn, not_after
         FROM gw_cert
        WHERE status = 'active' AND not_after > now()`,
    );
    const next = new Map<string, ActiveCert>();
    for (const r of rows) {
      next.set(normalizeFp(r.fingerprint256), {
        serial: r.serial,
        fingerprint256: normalizeFp(r.fingerprint256),
        cn: r.cn,
        notAfter: r.not_after,
      });
    }
    const previous = this.active;
    this.active = next;
    this.lastOkAt = Date.now();
    for (const [fp, cert] of previous) {
      if (!next.has(fp)) {
        this.logger.warn(`cert no longer active cn=${cert.cn} serial=${cert.serial}`);
        for (const h of this.handlers) h(cert, 'revoked');
      }
    }
  }

  private async startListener(): Promise<void> {
    if (this.stopped) return;
    const client = new pg.Client({ connectionString: this.config.auditDatabaseUrl });
    let reconnecting = false;
    const reconnect = () => {
      if (reconnecting || this.stopped) return;
      reconnecting = true;
      client.removeAllListeners();
      client.on('error', () => undefined);
      void client.end().catch(() => undefined);
      const t = setTimeout(() => {
        this.startListener()
          .then(() => this.refresh())
          .catch((err) => {
            this.logger.error(`registry listener reconnect failed: ${errMsg(err)}`);
            this.startListenerLater();
          });
      }, RECONNECT_MS);
      t.unref();
    };
    client.on('error', (err) => {
      this.logger.error(`registry listener error: ${errMsg(err)}`);
      reconnect();
    });
    client.on('end', reconnect);
    client.on('notification', () => void this.refresh());
    await client.connect();
    await client.query(`LISTEN ${LISTEN_CHANNEL}`);
    this.listener = client;
  }

  private startListenerLater(): void {
    if (this.stopped) return;
    const t = setTimeout(() => {
      this.startListener()
        .then(() => this.refresh())
        .catch(() => this.startListenerLater());
    }, RECONNECT_MS);
    t.unref();
  }
}

export function normalizeFp(fp: string): string {
  return fp.trim().toUpperCase();
}

function errMsg(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
