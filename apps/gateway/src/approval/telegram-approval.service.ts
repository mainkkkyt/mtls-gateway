import { Inject, Injectable, Logger, OnApplicationShutdown, OnModuleInit } from '@nestjs/common';
import { randomBytes } from 'node:crypto';

import { GATEWAY_CONFIG, type GatewayConfig } from '../config';

export interface ApprovalRequest {
  readonly eventId: string;
  readonly cn: string;
  readonly pgUser: string | null;
  readonly pgDatabase: string | null;
  readonly application: string | null;
  readonly sql: string;
  readonly paramCount: number;
  /** Why this statement needs approval, e.g. "UpdateStmt". */
  readonly reason: string;
}

export type ApprovalOutcome =
  | { readonly outcome: 'approved' | 'session' | 'denied'; readonly by: string }
  | { readonly outcome: 'timeout' | 'cancelled' | 'unavailable'; readonly by?: undefined };

/** What the auditor needs from an approval backend. */
export interface ApprovalGate {
  readonly sessionWindowMs: number;
  request(req: ApprovalRequest, signal: AbortSignal): Promise<ApprovalOutcome>;
  /**
   * Post a report of a write statement that runs without a new approval because
   * the connection's approval window is open. Resolves `false` if it could not
   * be delivered (the caller must then not run the statement).
   */
  report(req: ApprovalRequest, windowLeftMs: number): Promise<boolean>;
}

interface Pending {
  readonly messageId: number;
  readonly text: string;
  readonly timer: NodeJS.Timeout;
  readonly onAbort: () => void;
  readonly signal: AbortSignal;
  readonly resolve: (o: ApprovalOutcome) => void;
}

interface TgResult<T> {
  ok: boolean;
  result?: T;
  description?: string;
  parameters?: { retry_after?: number };
}

class TelegramError extends Error {
  constructor(
    message: string,
    readonly retryAfterSeconds?: number,
  ) {
    super(message);
  }
}

interface TgUpdate {
  update_id: number;
  callback_query?: {
    id: string;
    data?: string;
    from: { id: number; is_bot?: boolean; username?: string; first_name?: string };
    message?: { message_id: number; chat: { id: number } };
  };
}

const SQL_PREVIEW_CHARS = 1800;
const POLL_SECONDS = 25;

/**
 * Human approval of write statements through a Telegram bot: posts the
 * statement to a group with Approve / Approve-for-connection / Deny buttons and
 * waits for an authorised approver to press one.
 *
 * Fail-closed: anything that is not an explicit approval — deny, timeout,
 * Telegram errors, the connection going away — means the statement does not
 * run. Only the Bot API is used (long polling), so no public HTTP endpoint is
 * needed. Parameter values and result data are never sent to Telegram.
 */
@Injectable()
export class TelegramApprovalService implements ApprovalGate, OnModuleInit, OnApplicationShutdown {
  private readonly logger = new Logger(TelegramApprovalService.name);
  private readonly pending = new Map<string, Pending>();
  private readonly stop = new AbortController();
  private offset = 0;
  private polling = false;

  constructor(@Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig) {}

  get enabled(): boolean {
    return this.config.approvalPgUsers.length > 0;
  }

  get sessionWindowMs(): number {
    return this.config.approvalSessionWindowMs;
  }

  onModuleInit(): void {
    if (!this.enabled) return;
    this.logger.log(
      `write approval on for pg user(s) ${this.config.approvalPgUsers.join(',')} ` +
        `approvers=${this.config.telegramApproversAny ? 'any chat member' : this.config.telegramApproverIds.length} timeout=${this.config.approvalTimeoutMs / 1000}s`,
    );
    void this.pollLoop();
  }

  async onApplicationShutdown(): Promise<void> {
    this.stop.abort();
    await Promise.allSettled([...this.pending.keys()].map((t) => this.settle(t, { outcome: 'cancelled' }, 'gateway stopped')));
  }

  async request(req: ApprovalRequest, signal: AbortSignal): Promise<ApprovalOutcome> {
    if (signal.aborted) return { outcome: 'cancelled' };
    const token = randomBytes(8).toString('hex');
    const text = this.messageText(req);
    let messageId: number;
    try {
      const sent = await this.call<{ message_id: number }>('sendMessage', {
        chat_id: this.config.telegramChatId,
        text,
        parse_mode: 'HTML',
        disable_web_page_preview: true,
        reply_markup: {
          inline_keyboard: [
            [
              { text: '允许这一条', callback_data: `a:${token}` },
              { text: '拒绝', callback_data: `d:${token}` },
            ],
            [
              {
                text: `允许本连接 ${Math.round(this.config.approvalSessionWindowMs / 60_000)} 分钟`,
                callback_data: `s:${token}`,
              },
            ],
          ],
        },
      });
      messageId = sent.message_id;
    } catch (err) {
      this.logger.error(`could not post approval request for event ${req.eventId}: ${describe(err)}`);
      return { outcome: 'unavailable' };
    }

    return new Promise<ApprovalOutcome>((resolve) => {
      const timer = setTimeout(() => {
        void this.settle(token, { outcome: 'timeout' }, '已超时，语句未执行');
      }, this.config.approvalTimeoutMs);
      const onAbort = () => void this.settle(token, { outcome: 'cancelled' }, '连接已断开，请求作废');
      signal.addEventListener('abort', onAbort, { once: true });
      this.pending.set(token, { messageId, text, timer, onAbort, signal, resolve });
      // The connection may have gone while the message was being posted.
      if (signal.aborted) onAbort();
    });
  }

  async report(req: ApprovalRequest, windowLeftMs: number): Promise<boolean> {
    const text = this.messageText(req, `本连接审批窗口剩余约 ${Math.max(1, Math.ceil(windowLeftMs / 60_000))} 分钟。`, '生产库写操作报备（已按本连接审批窗口免审批执行）');
    // Delivery is part of the control: one retry (Telegram throttles bursts), then give up.
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        await this.call('sendMessage', {
          chat_id: this.config.telegramChatId,
          text,
          parse_mode: 'HTML',
          disable_web_page_preview: true,
          disable_notification: true,
        });
        return true;
      } catch (err) {
        const wait = err instanceof TelegramError ? err.retryAfterSeconds : undefined;
        this.logger.warn(`could not post window report for event ${req.eventId}: ${describe(err)}`);
        if (attempt === 0) await new Promise((r) => setTimeout(r, Math.min((wait ?? 1) * 1000, 5_000)));
      }
    }
    return false;
  }

  // ---- decisions ------------------------------------------------------------

  private async settle(token: string, outcome: ApprovalOutcome, note: string): Promise<void> {
    const p = this.pending.get(token);
    if (!p) return;
    this.pending.delete(token);
    clearTimeout(p.timer);
    p.signal.removeEventListener('abort', p.onAbort);
    p.resolve(outcome); // unblock the statement first; editing the message is best-effort
    try {
      await this.call('editMessageText', {
        chat_id: this.config.telegramChatId,
        message_id: p.messageId,
        text: `${p.text}\n\n${note}`,
        parse_mode: 'HTML',
        disable_web_page_preview: true,
        reply_markup: { inline_keyboard: [] },
      });
    } catch (err) {
      this.logger.warn(`could not update approval message: ${describe(err)}`);
    }
  }

  private async onCallback(cb: NonNullable<TgUpdate['callback_query']>): Promise<void> {
    const answer = (text: string, alert = false) =>
      this.call('answerCallbackQuery', { callback_query_id: cb.id, text, show_alert: alert }).catch(() => undefined);
    const m = /^([ads]):([0-9a-f]+)$/.exec(cb.data ?? '');
    if (!m) return void (await answer('无效的操作'));
    const [, action, token] = m;

    if (!(await this.isApprover(cb.from))) {
      this.logger.warn(`approval button pressed by non-approver telegram id ${cb.from.id}`);
      return void (await answer('你没有审批权限', true));
    }
    if (String(cb.message?.chat.id) !== String(this.config.telegramChatId)) {
      return void (await answer('无效的操作'));
    }
    const p = this.pending.get(token);
    if (!p || p.messageId !== cb.message?.message_id) return void (await answer('该请求已失效或已被处理'));

    const who = cb.from.username ? `@${cb.from.username}` : (cb.from.first_name ?? String(cb.from.id));
    const by = `${who} (${cb.from.id})`;
    if (action === 'd') {
      await answer('已拒绝');
      await this.settle(token, { outcome: 'denied', by }, `已被 ${escapeHtml(who)} 拒绝`);
    } else if (action === 's') {
      await answer('已允许（本连接）');
      await this.settle(token, { outcome: 'session', by }, `${escapeHtml(who)} 已允许本连接 ${Math.round(this.config.approvalSessionWindowMs / 60_000)} 分钟内的写操作；窗口内每条写操作仍会发到本群报备`);
    } else {
      await answer('已允许');
      await this.settle(token, { outcome: 'approved', by }, `已被 ${escapeHtml(who)} 允许`);
    }
  }

  /** Listed id, or (with `*`) a current member of the approval chat, verified live. */
  private async isApprover(from: { id: number; is_bot?: boolean }): Promise<boolean> {
    if (from.is_bot) return false;
    if (!this.config.telegramApproversAny) return this.config.telegramApproverIds.includes(from.id);
    try {
      const m = await this.call<{ status: string; is_member?: boolean }>('getChatMember', {
        chat_id: this.config.telegramChatId,
        user_id: from.id,
      });
      return m.status === 'creator' || m.status === 'administrator' || m.status === 'member' || (m.status === 'restricted' && m.is_member === true);
    } catch (err) {
      this.logger.warn(`could not verify chat membership of ${from.id}: ${describe(err)}`);
      return false; // cannot prove membership ⇒ not an approver
    }
  }

  // ---- Telegram plumbing ----------------------------------------------------

  private async pollLoop(): Promise<void> {
    if (this.polling) return;
    this.polling = true;
    let backoff = 1_000;
    while (!this.stop.signal.aborted) {
      try {
        const updates = await this.call<TgUpdate[]>(
          'getUpdates',
          { offset: this.offset, timeout: POLL_SECONDS, allowed_updates: ['callback_query'] },
          (POLL_SECONDS + 10) * 1000,
        );
        backoff = 1_000;
        for (const u of updates) {
          this.offset = u.update_id + 1;
          if (u.callback_query) {
            await this.onCallback(u.callback_query).catch((e) =>
              this.logger.error(`approval callback failed: ${describe(e)}`),
            );
          }
        }
      } catch (err) {
        if (this.stop.signal.aborted) break;
        this.logger.warn(`telegram polling error (retry in ${backoff / 1000}s): ${describe(err)}`);
        await new Promise((r) => setTimeout(r, backoff).unref());
        backoff = Math.min(backoff * 2, 30_000);
      }
    }
    this.polling = false;
  }

  private async call<T>(method: string, body: unknown, timeoutMs = 10_000): Promise<T> {
    const res = await fetch(`${this.config.telegramApiBase}/bot${this.config.telegramBotToken}/${method}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.any([AbortSignal.timeout(timeoutMs), this.stop.signal]),
    });
    const json = (await res.json().catch(() => null)) as TgResult<T> | null;
    if (!res.ok || !json?.ok) {
      throw new TelegramError(
        `telegram ${method} failed: ${res.status} ${json?.description ?? ''}`.trim(),
        json?.parameters?.retry_after,
      );
    }
    return json.result as T;
  }

  private messageText(r: ApprovalRequest, footer?: string, title = '生产库写操作审批'): string {
    const sql = r.sql.length > SQL_PREVIEW_CHARS ? `${r.sql.slice(0, SQL_PREVIEW_CHARS)}\n...(已截断，完整内容见审计库)` : r.sql;
    return [
      `<b>${escapeHtml(title)}</b>`,
      `申请人：<code>${escapeHtml(r.cn)}</code>`,
      `DB：<code>${escapeHtml(r.pgUser ?? '?')}</code> @ <code>${escapeHtml(r.pgDatabase ?? '?')}</code>` +
        (r.application ? `（${escapeHtml(r.application)}）` : ''),
      `类型：<code>${escapeHtml(r.reason)}</code> 参数：${r.paramCount} 个（不展示参数值）`,
      `审计事件：#${escapeHtml(r.eventId)}`,
      `<pre>${escapeHtml(sql)}</pre>`,
      footer ?? `${Math.round(this.config.approvalTimeoutMs / 1000)} 秒内未处理将自动拒绝。`,
    ].join('\n');
  }
}

function escapeHtml(s: string): string {
  return s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
}

/** Error text that can never contain the bot token (it lives in the request URL). */
function describe(err: unknown): string {
  if (err instanceof Error) {
    const code = (err.cause as { code?: string } | undefined)?.code;
    return code ? `${err.message} (${code})` : err.message;
  }
  return 'unknown error';
}
