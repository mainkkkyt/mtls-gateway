/**
 * Minimal PostgreSQL frontend/backend protocol (v3) framing and decoding —
 * just enough to audit statements and results. Everything here is read-only
 * with respect to the byte stream: frames keep their original bytes (`raw`) so
 * the proxy forwards exactly what it received.
 */

export class FrameError extends Error {}

export interface Frame {
  /** Message type byte; '' for the untyped first (startup-phase) client message. */
  readonly type: string;
  /** The complete frame exactly as seen on the wire (forwarded verbatim). */
  readonly raw: Buffer;
  /** Body after the type byte and 4-byte length (after the length for untyped). */
  readonly body: Buffer;
}

/**
 * Incremental frame splitter. Typed messages are `type(1) | length(4) | body`,
 * where length counts itself but not the type byte. The very first message a
 * client sends after TLS (StartupMessage / CancelRequest) has no type byte.
 */
export class FrameParser {
  private chunks: Buffer[] = [];
  private total = 0;
  private untyped: boolean;

  constructor(
    private readonly opts: { readonly untypedFirst: boolean; readonly maxFrameBytes: number },
  ) {
    this.untyped = opts.untypedFirst;
  }

  push(chunk: Buffer): Frame[] {
    this.chunks.push(chunk);
    this.total += chunk.length;
    const frames: Frame[] = [];
    const headerLen = () => (this.untyped ? 4 : 5);

    while (this.total >= headerLen()) {
      const head = this.peek(headerLen());
      const len = this.untyped ? head.readUInt32BE(0) : head.readUInt32BE(1);
      if (len < 4) throw new FrameError(`invalid frame length ${len}`);
      const frameLen = this.untyped ? len : len + 1;
      if (frameLen > this.opts.maxFrameBytes) {
        throw new FrameError(`frame of ${frameLen} bytes exceeds limit ${this.opts.maxFrameBytes}`);
      }
      if (this.total < frameLen) break;

      const all = this.coalesce();
      const raw = all.subarray(0, frameLen);
      const rest = all.subarray(frameLen);
      this.chunks = rest.length ? [rest] : [];
      this.total = rest.length;

      frames.push(
        this.untyped
          ? { type: '', raw, body: raw.subarray(4) }
          : { type: String.fromCharCode(raw[0]), raw, body: raw.subarray(5) },
      );
      this.untyped = false;
    }
    return frames;
  }

  private peek(n: number): Buffer {
    const first = this.chunks[0];
    return first.length >= n ? first : this.coalesce();
  }

  private coalesce(): Buffer {
    if (this.chunks.length > 1) {
      this.chunks = [Buffer.concat(this.chunks, this.total)];
    }
    return this.chunks[0];
  }
}

// ---- decoding helpers (all tolerant: return null on malformed input) --------

function cstr(buf: Buffer, offset: number): { value: string; next: number } | null {
  const end = buf.indexOf(0, offset);
  if (end === -1) return null;
  return { value: buf.toString('utf8', offset, end), next: end + 1 };
}

/** Cut a UTF-8 byte range to at most `max` bytes (decoding replaces a split sequence). */
export function utf8Capped(
  buf: Buffer,
  start: number,
  end: number,
  max: number,
): { text: string; truncated: boolean } {
  const len = end - start;
  if (len <= max) return { text: buf.toString('utf8', start, end), truncated: false };
  return { text: buf.toString('utf8', start, start + max), truncated: true };
}

export interface StartupInfo {
  readonly protocol: number;
  readonly params: Readonly<Record<string, string>>;
}

/** Body of the untyped first message (after its length): version + key/value pairs. */
export function parseStartup(body: Buffer): StartupInfo | null {
  if (body.length < 4) return null;
  const protocol = body.readUInt32BE(0);
  if (protocol !== 196608) return { protocol, params: {} }; // CancelRequest etc.
  const params: Record<string, string> = {};
  let off = 4;
  while (off < body.length && body[off] !== 0) {
    const k = cstr(body, off);
    if (!k) return null;
    const v = cstr(body, k.next);
    if (!v) return null;
    params[k.value] = v.value;
    off = v.next;
  }
  return { protocol, params };
}

export function parseQuery(body: Buffer): string | null {
  return cstr(body, 0)?.value ?? null;
}

export interface ParseMsg {
  readonly name: string;
  readonly query: string;
}

export function parseParse(body: Buffer, maxSqlBytes: number): (ParseMsg & { truncated: boolean }) | null {
  const name = cstr(body, 0);
  if (!name) return null;
  const end = body.indexOf(0, name.next);
  if (end === -1) return null;
  const sql = utf8Capped(body, name.next, end, maxSqlBytes);
  return { name: name.value, query: sql.text, truncated: sql.truncated };
}

export interface BindMsg {
  readonly portal: string;
  readonly statement: string;
  readonly params: ReadonlyArray<string | null>;
  readonly paramsTruncated: boolean;
  readonly resultFormats: readonly number[];
}

export function parseBind(body: Buffer, maxParamBytes: number): BindMsg | null {
  const portal = cstr(body, 0);
  if (!portal) return null;
  const stmt = cstr(body, portal.next);
  if (!stmt) return null;
  let off = stmt.next;
  if (off + 2 > body.length) return null;

  const nFormats = body.readUInt16BE(off);
  off += 2;
  if (off + nFormats * 2 > body.length) return null;
  const paramFormats: number[] = [];
  for (let i = 0; i < nFormats; i++, off += 2) paramFormats.push(body.readUInt16BE(off));

  if (off + 2 > body.length) return null;
  const nParams = body.readUInt16BE(off);
  off += 2;

  const params: Array<string | null> = [];
  let budget = maxParamBytes;
  let truncated = false;
  for (let i = 0; i < nParams; i++) {
    if (off + 4 > body.length) return null;
    const len = body.readInt32BE(off);
    off += 4;
    if (len === -1) {
      if (!truncated) params.push(null);
      continue;
    }
    if (off + len > body.length) return null;
    if (!truncated) {
      const fmt = paramFormats.length === 0 ? 0 : paramFormats.length === 1 ? paramFormats[0] : paramFormats[i] ?? 0;
      if (budget <= 0) {
        truncated = true;
      } else {
        const take = Math.min(len, budget);
        const text =
          fmt === 1
            ? '\\x' + body.toString('hex', off, off + take)
            : body.toString('utf8', off, off + take);
        params.push(text);
        budget -= take;
        if (take < len) truncated = true;
      }
    }
    off += len;
  }

  if (off + 2 > body.length) return null;
  const nResult = body.readUInt16BE(off);
  off += 2;
  const resultFormats: number[] = [];
  for (let i = 0; i < nResult && off + 2 <= body.length; i++, off += 2) {
    resultFormats.push(body.readUInt16BE(off));
  }
  return {
    portal: portal.value,
    statement: stmt.value,
    params,
    paramsTruncated: truncated,
    resultFormats,
  };
}

/** Execute: portal name (+ max rows, ignored). */
export function parseExecute(body: Buffer): string | null {
  return cstr(body, 0)?.value ?? null;
}

/** Close: ('S' statement | 'P' portal, name). */
export function parseClose(body: Buffer): { kind: string; name: string } | null {
  if (body.length < 2) return null;
  const name = cstr(body, 1);
  return name ? { kind: String.fromCharCode(body[0]), name: name.value } : null;
}

export interface ColumnInfo {
  readonly name: string;
  /** 0 = text, 1 = binary. */
  readonly format: number;
}

export function parseRowDescription(body: Buffer): ColumnInfo[] | null {
  if (body.length < 2) return null;
  const n = body.readUInt16BE(0);
  let off = 2;
  const cols: ColumnInfo[] = [];
  for (let i = 0; i < n; i++) {
    const name = cstr(body, off);
    if (!name) return null;
    off = name.next;
    if (off + 18 > body.length) return null;
    const format = body.readUInt16BE(off + 16);
    off += 18;
    cols.push({ name: name.value, format });
  }
  return cols;
}

/** Cell byte ranges of a DataRow; `null` marks SQL NULL. */
export function parseDataRow(body: Buffer): Array<[number, number] | null> | null {
  if (body.length < 2) return null;
  const n = body.readUInt16BE(0);
  let off = 2;
  const cells: Array<[number, number] | null> = [];
  for (let i = 0; i < n; i++) {
    if (off + 4 > body.length) return null;
    const len = body.readInt32BE(off);
    off += 4;
    if (len === -1) {
      cells.push(null);
      continue;
    }
    if (off + len > body.length) return null;
    cells.push([off, off + len]);
    off += len;
  }
  return cells;
}

export interface PgError {
  readonly code: string | null;
  readonly message: string | null;
}

export function parseErrorResponse(body: Buffer): PgError {
  let code: string | null = null;
  let message: string | null = null;
  let off = 0;
  while (off < body.length && body[off] !== 0) {
    const field = String.fromCharCode(body[off]);
    const v = cstr(body, off + 1);
    if (!v) break;
    if (field === 'C') code = v.value;
    else if (field === 'M') message = v.value;
    off = v.next;
  }
  return { code, message };
}

export function parseCommandTag(body: Buffer): string | null {
  return cstr(body, 0)?.value ?? null;
}

/** Row count embedded in a command tag (`SELECT 3`, `INSERT 0 5`, `UPDATE 2` …). */
export function tagRowCount(tag: string): number | null {
  const m = /\s(\d+)$/.exec(tag);
  return m ? Number(m[1]) : null;
}

/**
 * A FATAL ErrorResponse frame, sent to a client right before the proxy closes
 * the connection (e.g. a statement was not approved).
 */
export function buildFatalError(code: string, message: string): Buffer {
  const field = (tag: string, value: string) => Buffer.concat([Buffer.from(tag), Buffer.from(value + '\0')]);
  const body = Buffer.concat([
    field('S', 'FATAL'),
    field('V', 'FATAL'),
    field('C', code),
    field('M', message),
    Buffer.from([0]),
  ]);
  const head = Buffer.alloc(5);
  head.write('E', 0);
  head.writeUInt32BE(body.length + 4, 1);
  return Buffer.concat([head, body]);
}
