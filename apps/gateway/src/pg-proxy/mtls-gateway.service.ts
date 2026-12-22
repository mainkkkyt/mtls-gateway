import {
  Inject,
  Injectable,
  Logger,
  OnApplicationShutdown,
  OnModuleInit,
} from '@nestjs/common';
import net from 'node:net';
import tls from 'node:tls';

import { GATEWAY_CONFIG, type GatewayConfig } from '../config';
import { negotiateSsl } from './pg-protocol';

/**
 * PostgreSQL-aware mTLS gateway.
 *
 * Fronts an internal-only PostgreSQL over a public TCP endpoint, restricting
 * access by client-certificate CN. Per connection:
 *   1. Speak the Postgres SSL negotiation (reply 'S' to SSLRequest).
 *   2. Terminate TLS requiring a client certificate signed by our private CA.
 *   3. Allow only certificates whose CN is in ALLOWED_CNS (else drop + log).
 *   4. Forward the stream to the internal PostgreSQL (a read-only DB role, so a
 *      gateway compromise can never write).
 *
 * Identity/audit comes from the client cert CN, not the source IP (the upstream
 * TCP proxy does not preserve client IP). The CA *private* key never lives here
 * — only the CA certificate (to verify clients) and this gateway's own keypair.
 */
@Injectable()
export class MtlsGatewayService implements OnModuleInit, OnApplicationShutdown {
  private readonly logger = new Logger(MtlsGatewayService.name);
  private readonly tlsOptions: tls.TlsOptions;
  private server?: net.Server;

  constructor(@Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig) {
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
  }

  onModuleInit(): Promise<void> {
    return new Promise<void>((resolve, reject) => {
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
            `allowlist=${this.config.allowedCns.size} cn(s)`,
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
      this.logger.warn(`reject edge=${edge} reason=tls/clientcert err=${errMsg(err)}`);
      raw.destroy();
      return;
    }

    const cnRaw = tlsSocket.getPeerCertificate()?.subject?.CN;
    const cn = Array.isArray(cnRaw) ? cnRaw[0] : cnRaw;
    if (!cn || !this.config.allowedCns.has(cn)) {
      this.logger.warn(`deny edge=${edge} cn=${JSON.stringify(cn ?? null)} reason=not-allowlisted`);
      tlsSocket.destroy();
      return;
    }

    this.proxyToUpstream(tlsSocket, edge, cn);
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

  private proxyToUpstream(client: tls.TLSSocket, edge: string, cn: string): void {
    const started = Date.now();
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

    const onUpstreamReady = () => {
      this.logger.log(
        `open edge=${edge} cn=${cn} upstream=${this.config.upstreamHost}:${this.config.upstreamPort}`,
      );
      client.pipe(upstream);
      upstream.pipe(client);
    };
    upstream.once(this.config.upstreamTls ? 'secureConnect' : 'connect', onUpstreamReady);

    const teardown = (err?: Error) => {
      if (err) {
        this.logger.warn(`error edge=${edge} cn=${cn} err=${errMsg(err)}`);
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
      this.logger.log(
        `close edge=${edge} cn=${cn} dur=${((Date.now() - started) / 1000).toFixed(1)}s`,
      );
      client.destroy();
      upstream.destroy();
    };
    client.once('close', close);
    upstream.once('close', close);
  }
}

function errMsg(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
