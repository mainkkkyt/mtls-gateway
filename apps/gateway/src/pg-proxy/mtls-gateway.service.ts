import {
  Inject,
  Injectable,
  Logger,
  OnApplicationShutdown,
  OnModuleInit,
} from '@nestjs/common';
import net from 'node:net';
import tls from 'node:tls';

import { TelegramApprovalService } from '../approval/telegram-approval.service';
import { AuditDbService, type RowRef } from '../audit/audit-db.service';
import { GATEWAY_CONFIG, type GatewayConfig } from '../config';
import { type ActiveCert, CertRegistryService } from '../registry/cert-registry.service';
import { negotiateSsl } from './pg-protocol';
import { buildFatalError, type Frame, FrameParser } from './pg-wire';
import { ApprovalDeniedError, AuditUnavailableError, SessionAuditor } from './session-auditor';

/** Largest single protocol message we are willing to buffer (audit needs whole frames). */
const MAX_FRAME_BYTES = 64 * 1024 * 1024;
/** Client frames queued ahead of the audit-then-forward loop before we apply back-pressure. */
const MAX_PENDING_FRAMES = 64;
/**
 * Extended-protocol frames that only queue state on the server (Parse, Bind,
 * Describe, Close). They are held back until a frame that makes the server act
 * (Execute/Sync/Flush/Query/…) so that the audit record — and the queue entry
 * result capture relies on — exists BEFORE the server can answer any of them.
 */
const HELD_TYPES = new Set(['P', 'B', 'D', 'C']);
const MAX_HELD_BYTES = 1024 * 1024;

/**
 * PostgreSQL-aware mTLS gateway with statement-level audit.
 *
 * Per connection:
 *   1. Speak the Postgres SSL negotiation (reply 'S' to SSLRequest).
 *   2. Terminate TLS requiring a client certificate signed by our private CA.
 *   3. Admit only certificates that are registered and active in the registry
 *      (by fingerprint); refuse everything while the audit DB is unavailable.
 *   4. Forward to the internal PostgreSQL (a read-only DB role). Every statement
 *      is written to the audit DB BEFORE it is forwarded, and the server's
 *      result is recorded when it completes.
 *
 * Identity/audit comes from the client certificate, not the source IP (the
 * upstream TCP proxy does not preserve client IP). The CA *private* key never
 * lives here — only the CA certificate (to verify clients) and this gateway's
 * own keypair.
 */
@Injectable()
export class MtlsGatewayService implements OnModuleInit, OnApplicationShutdown {
  private readonly logger = new Logger(MtlsGatewayService.name);
  private readonly tlsOptions: tls.TlsOptions;
  private server?: net.Server;
  /** Live connections per certificate fingerprint, so revocation can cut them. */
  private readonly live = new Map<string, Set<(reason: string) => void>>();

  constructor(
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    private readonly audit: AuditDbService,
    private readonly registry: CertRegistryService,
    private readonly approvals: TelegramApprovalService,
  ) {
    this.tlsOptions = {
      ca: config.caCert,
      cert: config.serverCert,
      key: config.serverKey,
      // mTLS: require a client cert and verify it against our CA. A full
      // `tls.Server` (unlike a bare TLSSocket) actually runs this verification
      // and rejects unauthorized peers before `secureConnection` fires.
      requestCert: true,
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
    };
    this.registry.onRevoked((cert) => {
      const conns = this.live.get(cert.fingerprint256);
      if (!conns?.size) return;
      this.logger.warn(`cutting ${conns.size} live connection(s) of revoked cert cn=${cert.cn} serial=${cert.serial}`);
      void this.audit.logAccess('revoke-cut', {
        cn: cert.cn,
        serial: cert.serial,
        detail: `${conns.size} connection(s) terminated`,
      });
      for (const kill of [...conns]) kill('certificate-revoked');
    });
  }

  async onModuleInit(): Promise<void> {
    // Nothing is served until the audit DB and the certificate registry are up.
    await this.registry.ensureReady();
    await new Promise<void>((resolve, reject) => {
      const server = net.createServer((socket) => {
        void this.handle(socket);
      });
      server.on('error', reject);
      // '::' with IPV6_V6ONLY off accepts both IPv4 and IPv6.
      server.listen(this.config.listenPort, '::', () => {
        server.off('error', reject);
        this.server = server;
        this.logger.log(
          `listening port=${this.config.listenPort} ` +
            `upstream=${this.config.upstreamHost}:${this.config.upstreamPort} ` +
            `upstream_tls=${this.config.upstreamTls} ` +
            `registry=${this.registry.activeCount()} active cert(s) audit=on`,
        );
        resolve();
      });
    });
  }

  onApplicationShutdown(): Promise<void> {
    return new Promise<void>((resolve) => {
      if (!this.server) {
        resolve();
        return;
      }
      this.server.close(() => resolve());
    });
  }

  private async handle(raw: net.Socket): Promise<void> {
    const edge = `${raw.remoteAddress}:${raw.remotePort}`; // upstream edge, not the real client
    raw.setTimeout(30_000);
    raw.once('timeout', () => raw.destroy());

    let negotiation: Awaited<ReturnType<typeof negotiateSsl>>;
    try {
      negotiation = await negotiateSsl(raw);
    } catch (err) {
      this.logger.warn(`reject edge=${edge} reason=negotiation err=${errMsg(err)}`);
      raw.destroy();
      return;
    }
    if (negotiation !== 'ssl') {
      this.logger.warn(`reject edge=${edge} reason=no-ssl`);
      raw.destroy();
      return;
    }

    let tlsSocket: tls.TLSSocket;
    try {
      tlsSocket = await this.upgradeTls(raw);
    } catch (err) {
      // Internet noise (scanners, no cert): stdout only — never a DB write.
      this.logger.warn(`reject edge=${edge} reason=tls/clientcert err=${errMsg(err)}`);
      raw.destroy();
      return;
    }

    const peer = tlsSocket.getPeerCertificate();
    const cnRaw = peer?.subject?.CN;
    const peerCn = (Array.isArray(cnRaw) ? cnRaw[0] : cnRaw) ?? null;

    if (!this.audit.isHealthy() || !this.registry.isFresh()) {
      this.logger.error(`deny edge=${edge} cn=${JSON.stringify(peerCn)} reason=audit-unavailable`);
      tlsSocket.destroy();
      return;
    }
    const cert = this.registry.lookup(peer?.fingerprint256);
    if (!cert) {
      this.logger.warn(`deny edge=${edge} cn=${JSON.stringify(peerCn)} reason=not-registered-or-revoked`);
      void this.audit.logAccess('deny', {
        cn: peerCn,
        serial: peer?.serialNumber ?? null,
        edge,
        detail: 'certificate not registered, revoked or expired',
      });
      tlsSocket.destroy();
      return;
    }

    let session: RowRef;
    try {
      session = await this.audit.openSession({
        cn: cert.cn,
        certSerial: cert.serial,
        certFingerprint: cert.fingerprint256,
        edge,
      });
    } catch (err) {
      this.logger.error(`deny edge=${edge} cn=${cert.cn} reason=audit-unavailable err=${errMsg(err)}`);
      tlsSocket.destroy();
      return;
    }
    this.proxyToUpstream(tlsSocket, edge, cert, session);
  }

  private upgradeTls(raw: net.Socket): Promise<tls.TLSSocket> {
    return new Promise<tls.TLSSocket>((resolve, reject) => {
      raw.setTimeout(0);
      // A per-connection, non-listening tls.Server performs full client-cert
      // CA verification and only emits `secureConnection` for authorized peers;
      // an invalid/absent cert surfaces as `tlsClientError`, and a peer that
      // aborts mid-handshake just closes the socket — settle on all three so
      // every connection reaches a logged outcome.
      const tlsServer = tls.createServer(this.tlsOptions);
      let settled = false;
      const onSecure = (tlsSocket: tls.TLSSocket) => done(() => resolve(tlsSocket));
      const onClientErr = (err: Error) => done(() => reject(err));
      const onRawFail = () =>
        done(() => reject(new Error('connection closed during TLS handshake')));
      const done = (fn: () => void) => {
        if (settled) return;
        settled = true;
        tlsServer.off('secureConnection', onSecure);
        tlsServer.off('tlsClientError', onClientErr);
        raw.off('error', onRawFail);
        raw.off('close', onRawFail);
        tlsServer.close();
        fn();
      };
      tlsServer.on('secureConnection', onSecure);
      tlsServer.on('tlsClientError', onClientErr);
      raw.on('error', onRawFail);
      raw.on('close', onRawFail);
      tlsServer.emit('connection', raw);
    });
  }

  private proxyToUpstream(
    client: tls.TLSSocket,
    edge: string,
    cert: ActiveCert,
    session: RowRef,
  ): void {
    const started = Date.now();
    const auditor = new SessionAuditor(
      this.audit,
      this.config,
      session,
      cert.cn,
      cert.serial,
      this.approvals.enabled ? this.approvals : null,
    );
    const upstream = this.config.upstreamTls
      ? tls.connect({
          host: this.config.upstreamHost,
          port: this.config.upstreamPort,
          rejectUnauthorized: false, // private network; trust internal endpoint
        })
      : net.createConnection({
          host: this.config.upstreamHost,
          port: this.config.upstreamPort,
        });

    // Request/response protocol of tiny messages: Nagle + delayed ACK would add
    // ~40 ms to every round trip.
    client.setNoDelay(true);
    upstream.setNoDelay(true);
    // A statement can wait minutes for approval with the connection idle: keep
    // idle-timeout middleboxes from dropping it.
    client.setKeepAlive(true, 30_000);
    upstream.setKeepAlive(true, 30_000);

    let closeReason: string | null = null;
    const setReason = (r: string) => {
      closeReason ??= r;
    };
    const kill = (reason: string) => {
      setReason(reason);
      client.destroy();
      upstream.destroy();
    };
    let conns = this.live.get(cert.fingerprint256);
    if (!conns) {
      conns = new Set();
      this.live.set(cert.fingerprint256, conns);
    }
    conns.add(kill);

    // ---- client → upstream: parse, audit, then forward (ordered, back-pressured)
    const clientParser = new FrameParser({ untypedFirst: true, maxFrameBytes: MAX_FRAME_BYTES });
    const pending: Frame[] = [];
    let held: Buffer[] = [];
    let heldBytes = 0;
    let pumping = false;
    let paused = false;
    let clientEnded = false;

    const waitDrain = () =>
      new Promise<void>((resolve) => {
        const done = () => {
          upstream.off('drain', done);
          upstream.off('close', done);
          resolve();
        };
        upstream.once('drain', done);
        upstream.once('close', done);
      });

    const pump = async () => {
      if (pumping) return;
      pumping = true;
      try {
        while (pending.length > 0 && !upstream.destroyed) {
          const frame = pending.shift() as Frame;
          await auditor.onClientFrame(frame); // throws ⇒ nothing unaudited reaches PG
          if (HELD_TYPES.has(frame.type) && heldBytes + frame.raw.length <= MAX_HELD_BYTES) {
            held.push(frame.raw);
            heldBytes += frame.raw.length;
          } else {
            const out = held.length ? Buffer.concat([...held, frame.raw]) : frame.raw;
            held = [];
            heldBytes = 0;
            if (!upstream.write(out)) await waitDrain();
          }
          if (paused && pending.length < MAX_PENDING_FRAMES / 2) {
            paused = false;
            client.resume();
          }
        }
      } catch (err) {
        if (err instanceof ApprovalDeniedError) {
          this.logger.warn(`write not approved edge=${edge} cn=${cert.cn} outcome=${err.outcome}`);
          setReason(`approval-${err.outcome}`);
          const message =
            err.outcome === 'timeout'
              ? 'statement not executed: approval timed out'
              : err.outcome === 'unavailable'
                ? 'statement not executed: approval service unavailable'
                : 'statement not executed: not approved';
          // Tell the client why, flush, then close; nothing was forwarded upstream.
          client.end(buildFatalError(err.outcome === 'unavailable' ? '58000' : '42501', message), () => client.destroy());
          setTimeout(() => client.destroy(), 2_000).unref();
          upstream.destroy();
        } else if (err instanceof AuditUnavailableError) {
          this.logger.error(`audit-unavailable edge=${edge} cn=${cert.cn}: ${errMsg(err)}`);
          kill('audit-unavailable');
        } else {
          this.logger.warn(`error edge=${edge} cn=${cert.cn} err=${errMsg(err)}`);
          kill('error');
        }
      } finally {
        pumping = false;
      }
      if (clientEnded && pending.length === 0 && !upstream.destroyed) upstream.end();
    };

    const onClientData = (chunk: Buffer) => {
      let frames: Frame[];
      try {
        frames = clientParser.push(chunk);
      } catch (err) {
        this.logger.warn(`protocol edge=${edge} cn=${cert.cn} err=${errMsg(err)}`);
        kill('protocol-error');
        return;
      }
      pending.push(...frames);
      if (!paused && pending.length >= MAX_PENDING_FRAMES) {
        paused = true;
        client.pause();
      }
      void pump();
    };

    // ---- upstream → client: forward verbatim, tap a copy for result capture ----
    const serverParser = new FrameParser({ untypedFirst: false, maxFrameBytes: MAX_FRAME_BYTES });
    let tapDead = false;
    const onUpstreamData = (chunk: Buffer) => {
      if (tapDead) return;
      try {
        for (const frame of serverParser.push(chunk)) auditor.onServerFrame(frame);
      } catch (err) {
        tapDead = true; // traffic keeps flowing; only result capture stops
        this.logger.warn(`result-capture off edge=${edge} cn=${cert.cn} err=${errMsg(err)}`);
      }
    };

    const onUpstreamReady = () => {
      this.logger.log(
        `open edge=${edge} cn=${cert.cn} serial=${cert.serial} session=${session.id} ` +
          `upstream=${this.config.upstreamHost}:${this.config.upstreamPort}`,
      );
      upstream.on('data', onUpstreamData);
      upstream.pipe(client);
      client.on('data', onClientData);
      client.once('end', () => {
        clientEnded = true;
        void pump();
      });
    };
    upstream.once(this.config.upstreamTls ? 'secureConnect' : 'connect', onUpstreamReady);

    const teardown = (err?: Error) => {
      if (err) {
        this.logger.warn(`error edge=${edge} cn=${cert.cn} err=${errMsg(err)}`);
        setReason(`error: ${err.message}`.slice(0, 200));
      }
      client.destroy();
      upstream.destroy();
    };
    client.on('error', teardown);
    upstream.on('error', teardown);

    let closed = false;
    const close = () => {
      if (closed) return;
      closed = true;
      conns.delete(kill);
      if (conns.size === 0) this.live.delete(cert.fingerprint256);
      client.destroy();
      upstream.destroy();
      this.logger.log(
        `close edge=${edge} cn=${cert.cn} session=${session.id} ` +
          `dur=${((Date.now() - started) / 1000).toFixed(1)}s reason=${closeReason ?? 'closed'}`,
      );
      void auditor
        .shutdown()
        .then(() => this.audit.closeSession(session, closeReason ?? 'closed'))
        .catch((err) => this.logger.error(`session close audit failed: ${errMsg(err)}`));
    };
    client.once('close', close);
    upstream.once('close', close);
  }
}

function errMsg(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
