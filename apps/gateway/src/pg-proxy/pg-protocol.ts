import type { Socket } from 'node:net';

/**
 * PostgreSQL startup negotiation magic codes (sent as a 4-byte length prefix of
 * `8` followed by the 4-byte code). See the Postgres frontend/backend protocol.
 */
export const SSL_REQUEST_CODE = 80877103;
export const GSSENC_REQUEST_CODE = 80877104;

/** Length (bytes) of an SSLRequest / GSSENCRequest message body. */
const NEGOTIATION_MESSAGE_LENGTH = 8;

/**
 * Read exactly `n` bytes from a paused socket without switching it to flowing
 * mode. Any bytes that arrive beyond `n` stay in the socket's internal read
 * buffer, so a subsequent TLS wrap of the same socket still sees them.
 */
export function readExactly(socket: Socket, n: number): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;

    const cleanup = () => {
      socket.off('readable', onReadable);
      socket.off('end', onEnd);
      socket.off('error', onError);
    };
    const onReadable = () => {
      let chunk: Buffer | null;
      while (total < n && (chunk = socket.read(n - total) as Buffer | null)) {
        chunks.push(chunk);
        total += chunk.length;
      }
      if (total >= n) {
        cleanup();
        resolve(Buffer.concat(chunks, total));
      }
    };
    const onEnd = () => {
      cleanup();
      reject(new Error('peer closed during negotiation'));
    };
    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };

    socket.on('readable', onReadable);
    socket.on('end', onEnd);
    socket.on('error', onError);
    onReadable();
  });
}

export type NegotiationResult = 'ssl' | 'refused';

/**
 * Consume the client's pre-TLS negotiation. Replies `S` to an SSLRequest (so a
 * plain `psql sslmode=verify-full` connects directly) and `N` to a
 * GSSENCRequest (the client then retries with SSLRequest). Returns once TLS is
 * agreed, or `refused` for any non-SSL startup (plain StartupMessage /
 * CancelRequest) — which the caller drops.
 */
export async function negotiateSsl(socket: Socket): Promise<NegotiationResult> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const header = await readExactly(socket, 4);
    const length = header.readUInt32BE(0);
    if (length !== NEGOTIATION_MESSAGE_LENGTH) {
      return 'refused';
    }
    const code = (await readExactly(socket, 4)).readUInt32BE(0);
    if (code === SSL_REQUEST_CODE) {
      await write(socket, Buffer.from('S'));
      return 'ssl';
    }
    if (code === GSSENC_REQUEST_CODE) {
      await write(socket, Buffer.from('N')); // no GSSAPI; client retries with SSL
      continue;
    }
    return 'refused';
  }
  return 'refused';
}

function write(socket: Socket, data: Buffer): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    socket.write(data, (err) => (err ? reject(err) : resolve()));
  });
}
