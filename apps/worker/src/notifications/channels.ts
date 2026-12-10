import { redactSensitive } from '../security/redact';
import {
  SsrfBlockedError,
  assertSafePublicUrl,
  safeFetchWithRedirects,
} from '../security/ssrf';
import type { NotificationAlertType, NotificationSeverity } from './policy';
import {
  renderEmailHtmlReport,
  renderFeishuInteractiveCard,
  renderRichMarkdownReport,
  renderTelegramHtmlMessages,
  renderWeComMarkdownMessages,
  type NotificationRichReport,
} from './rich-format';

export type BuiltinChannelType =
  | 'telegram'
  | 'feishu'
  | 'wecom'
  | 'pushplus'
  | 'email_cf'
  | 'email_resend'
  | 'email_brevo'
  | 'webhook'
  | 'apprise';

export type ChannelType = BuiltinChannelType | (string & {});

export interface NotificationChannelDescriptor {
  id: string;
  name?: string;
  channelType: ChannelType;
  config: Record<string, unknown>;
}

export interface NotificationMessage {
  title: string;
  content: string;
  alertType?: NotificationAlertType;
  severity?: NotificationSeverity;
  templateVars?: Record<string, string | number | boolean | null | undefined>;
  richReport?: NotificationRichReport;
}

export interface EmailBindingLike {
  send(message: unknown): Promise<void>;
}

export interface ChannelSendOptions {
  fetchImpl?: typeof fetch;
  emailBinding?: EmailBindingLike;
  nowMs?: number;
  timeoutMs?: number;
}

export interface ChannelDeliveryResult {
  ok: boolean;
  channelId: string;
  channelType: string;
  httpStatus?: number;
  chunksSent: number;
  errorCode?: string;
  errorMessage?: string;
}

export type ChannelSender = (
  channel: NotificationChannelDescriptor,
  message: NotificationMessage,
  opts: Required<Pick<ChannelSendOptions, 'nowMs' | 'timeoutMs'>> &
    Pick<ChannelSendOptions, 'fetchImpl' | 'emailBinding'>,
) => Promise<ChannelDeliveryResult>;

export const TELEGRAM_MAX_CHARS = 4096;
export const WECOM_MAX_BYTES = 4096;
export const DEFAULT_CHANNEL_TIMEOUT_MS = 10_000;
export const MAX_CHANNEL_TIMEOUT_MS = 10_000;
const MAX_RESPONSE_BYTES = 65_536;
const MAX_WEBHOOK_REDIRECTS = 3;
const MAX_ERROR_LEN = 500;

const textEncoder = new TextEncoder();

const FORBIDDEN_TEMPLATE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const TEMPLATE_PLACEHOLDER_RE = /\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}/g;
const TELEGRAM_BOT_PATH_RE = /\/bot[^/\s?#]+/gi;
const FEISHU_HOOK_PATH_RE = /\/hook\/[^/\s?#]+/gi;
const APPRISE_NOTIFY_PATH_RE = /\/notify\/[^/\s?#]+/gi;
const NON_HTTP_URI_RE = /(?<![a-zA-Z0-9+.-])([a-zA-Z][a-zA-Z0-9+.-]{1,31}):\/\/[^\s"'<>`]+/g;
const SUBREQUEST_LIMIT_RE = /too\s+many\s+subrequests|subrequest\s+limit/i;

function utf8CodePointBytes(codePoint: number): number {
  if (codePoint <= 0x7f) return 1;
  if (codePoint <= 0x7ff) return 2;
  if (codePoint <= 0xffff) return 3;
  return 4;
}

function utf8ByteLength(text: string): number {
  let bytes = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.codePointAt(i)!;
    bytes += utf8CodePointBytes(code);
    if (code > 0xffff) {
      i += 1;
    }
  }
  return bytes;
}

function encodeBase64(bytes: Uint8Array): string {
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

/**
 * Splits a message into chunks not exceeding `maxLimit` in either UTF-16 `'chars'` (Telegram 4096)
 * or UTF-8 `'bytes'` (WeCom 4096). Prefers `\n` boundaries so lines are never broken unless a
 * single line exceeds `maxLimit`, in which case it splits strictly on Unicode codepoint boundaries
 * (never splitting surrogate pairs or multi-byte UTF-8 characters).
 */
export function splitMessageByLimit(
  text: string,
  maxLimit: number,
  mode: 'chars' | 'bytes' = 'chars',
): string[] {
  if (!Number.isInteger(maxLimit) || maxLimit < 1) {
    throw new RangeError('maxLimit must be a positive integer');
  }

  const measure = mode === 'bytes' ? utf8ByteLength : (s: string) => s.length;
  if (measure(text) <= maxLimit) {
    return [text];
  }

  const lines = text.split('\n');
  const chunks: string[] = [];
  let currentChunk = '';
  let currentSize = 0;
  let hasCurrent = false;

  for (const line of lines) {
    const lineSize = measure(line);

    if (hasCurrent) {
      // '\n' is always 1 char and 1 UTF-8 byte
      if (currentSize + 1 + lineSize <= maxLimit) {
        currentChunk += `\n${line}`;
        currentSize += 1 + lineSize;
        continue;
      }
      chunks.push(currentChunk);
      currentChunk = '';
      currentSize = 0;
      hasCurrent = false;
    }

    if (lineSize <= maxLimit) {
      currentChunk = line;
      currentSize = lineSize;
      hasCurrent = true;
      continue;
    }

    // Single line exceeds maxLimit: split strictly on full Unicode codepoint boundaries
    let piece = '';
    let pieceSize = 0;
    for (const cp of line) {
      const cpSize = mode === 'bytes' ? utf8CodePointBytes(cp.codePointAt(0)!) : cp.length;
      if (piece.length > 0 && pieceSize + cpSize > maxLimit) {
        chunks.push(piece);
        piece = cp;
        pieceSize = cpSize;
      } else if (piece.length === 0 && cpSize > maxLimit) {
        // Defensive guard if caller passed an impossibly small limit (< 4 bytes / < 2 chars)
        chunks.push(cp);
      } else {
        piece += cp;
        pieceSize += cpSize;
      }
    }

    if (piece.length > 0) {
      currentChunk = piece;
      currentSize = pieceSize;
      hasCurrent = true;
    }
  }

  if (hasCurrent) {
    chunks.push(currentChunk);
  }

  return chunks;
}

/**
 * Computes Feishu custom bot webhook v2 signature:
 * Base64(HMAC-SHA256(key = `${timestampSec}\n${secret}`, message = "")).
 */
export async function computeFeishuSign(timestampSec: string, secret: string): Promise<string> {
  const stringToSign = `${timestampSec}\n${secret}`;
  const key = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(stringToSign),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign('HMAC', key, new Uint8Array(0));
  return encodeBase64(new Uint8Array(signature));
}

/**
 * Strictly renders `{{key}}` placeholders from own properties of `vars` without `eval`,
 * `Function`, or prototype traversal. When `opts.jsonEscape` is true, substituted values are
 * JSON-string-escaped so they can safely interpolate inside JSON string literals.
 */
export function renderRestrictedTemplate(
  template: string,
  vars: Record<string, string | number | boolean | null | undefined>,
  opts?: { jsonEscape?: boolean },
): string {
  const jsonEscape = opts?.jsonEscape === true;
  return template.replace(TEMPLATE_PLACEHOLDER_RE, (_match, rawKey: string) => {
    const segments = rawKey.split('.');
    if (
      FORBIDDEN_TEMPLATE_KEYS.has(rawKey) ||
      segments.some((seg) => FORBIDDEN_TEMPLATE_KEYS.has(seg)) ||
      !Object.prototype.hasOwnProperty.call(vars, rawKey)
    ) {
      return '';
    }
    const rawVal = vars[rawKey];
    if (rawVal === null || rawVal === undefined) {
      return '';
    }
    const strVal = String(rawVal);
    if (!jsonEscape) {
      return strVal;
    }
    return JSON.stringify(strVal).slice(1, -1);
  });
}

function scrubChannelError(raw: unknown, secrets: readonly string[]): string {
  let msg = raw instanceof Error ? raw.message : String(raw);

  // Deduplicate and sort explicit secrets (raw and URL-encoded) by descending length so a shorter
  // prefix secret never replaces the start of a longer secret and leaves its suffix exposed.
  const needles = new Set<string>();
  for (const secret of secrets) {
    if (!secret || secret.length < 4) {
      continue;
    }
    needles.add(secret);
    const encoded = encodeURIComponent(secret);
    if (encoded.length >= 4) {
      needles.add(encoded);
    }
  }
  const sortedNeedles = [...needles].sort((a, b) => b.length - a.length);
  for (const needle of sortedNeedles) {
    if (msg.includes(needle)) {
      msg = msg.split(needle).join('[REDACTED]');
    }
  }

  // Mask Telegram /bot<token>, Feishu /hook/<token>, and Apprise /notify/<key> path patterns
  msg = msg.replace(TELEGRAM_BOT_PATH_RE, '/bot[REDACTED]');
  msg = msg.replace(FEISHU_HOOK_PATH_RE, '/hook/[REDACTED]');
  msg = msg.replace(APPRISE_NOTIFY_PATH_RE, '/notify/[REDACTED]');
  // Mask non-HTTP(S) scheme URIs (e.g. Apprise tgram://BOT_TOKEN/CHAT_ID, discord://ID/TOKEN)
  msg = msg.replace(NON_HTTP_URI_RE, (full, scheme: string) =>
    scheme.toLowerCase() === 'http' || scheme.toLowerCase() === 'https'
      ? full
      : `${scheme}://[REDACTED]`,
  );

  const redacted = String(redactSensitive(msg)).trim();
  const safe = redacted.length > 0 ? redacted : 'Unknown delivery error';
  return safe.length > MAX_ERROR_LEN ? `${safe.slice(0, MAX_ERROR_LEN - 3)}...` : safe;
}

function classifyErrorCode(err: unknown): string {
  if (err instanceof SsrfBlockedError) {
    return 'SSRF_BLOCKED';
  }
  const msg = err instanceof Error ? err.message : String(err);
  if (SUBREQUEST_LIMIT_RE.test(msg)) {
    return 'SUBREQUEST_LIMIT';
  }
  if (/timeout|timed out|aborted/i.test(msg)) {
    return 'TIMEOUT';
  }
  return 'NETWORK_ERROR';
}

function formatFullText(message: Pick<NotificationMessage, 'title' | 'content'>): string {
  const title = message.title.trim();
  const content = message.content.trim();
  if (title.length > 0 && content.length > 0) {
    return `${title}\n${content}`;
  }
  return title || content;
}

/**
 * Estimates external HTTP fetch subrequests required to send `message` on `channelType`,
 * accounting for Telegram (4096-char plain or rich HTML) and WeCom (4096-byte plain or rich Markdown)
 * multi-chunk splitting and `email_cf` (0 external HTTP subrequests).
 */
export function estimateChannelMessageSubrequests(
  channelType: string,
  message: Pick<NotificationMessage, 'title' | 'content' | 'alertType' | 'severity' | 'richReport'>,
  opts?: { channelConfig?: Record<string, unknown>; nowMs?: number },
): number {
  const normalized = channelType.trim().toLowerCase();
  if (normalized === 'email_cf') {
    return 0;
  }
  const nowMs = opts?.nowMs ?? Date.now();
  const cfg = opts?.channelConfig ?? {};
  if (normalized === 'telegram') {
    const rawParseMode = readNonEmptyString(cfg, 'parseMode');
    const lowerMode = rawParseMode?.toLowerCase();
    const isExplicitPlain = lowerMode === 'text' || lowerMode === 'plain';
    const useRichHtml =
      !isExplicitPlain &&
      (lowerMode === 'html' || (!rawParseMode && Boolean(message.richReport)));
    if (useRichHtml) {
      return Math.max(1, renderTelegramHtmlMessages(message, nowMs).length);
    }
    return Math.max(1, splitMessageByLimit(formatFullText(message), TELEGRAM_MAX_CHARS, 'chars').length);
  }
  if (normalized === 'wecom') {
    const msgType = cfg.msgType === 'markdown' ? 'markdown' : 'text';
    if (msgType === 'markdown' && message.richReport) {
      return Math.max(1, renderWeComMarkdownMessages(message, nowMs).length);
    }
    return Math.max(1, splitMessageByLimit(formatFullText(message), WECOM_MAX_BYTES, 'bytes').length);
  }
  return 1;
}

function readNonEmptyString(obj: Record<string, unknown>, key: string): string | null {
  const v = obj[key];
  if (typeof v !== 'string') {
    return null;
  }
  const trimmed = v.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function readRecipients(raw: unknown): string[] {
  if (typeof raw === 'string') {
    return raw
      .split(/[,;\s]+/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }
  if (Array.isArray(raw)) {
    return raw
      .filter((v): v is string => typeof v === 'string')
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }
  return [];
}

function tryParseJsonObject(text: string): Record<string, unknown> | null {
  if (!text || text.trim().length === 0) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(text);
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

function extractUrlSecrets(rawUrl: string): string[] {
  const out: string[] = [];
  try {
    const parsed = new URL(rawUrl);
    if (parsed.password) out.push(parsed.password);
    if (parsed.username) out.push(parsed.username);
    for (const [, val] of parsed.searchParams.entries()) {
      if (val.length >= 6) {
        out.push(val);
      }
    }
    const segments = parsed.pathname.split('/').filter((s) => s.length >= 12);
    const lastSeg = segments[segments.length - 1];
    if (lastSeg) {
      out.push(lastSeg);
    }
  } catch {
    // ignore malformed URL
  }
  return out;
}

function formatEmailSubject(config: Record<string, unknown>, title: string): string {
  const prefix = readNonEmptyString(config, 'subjectPrefix');
  return prefix ? `${prefix} ${title}` : title;
}

function invalidConfigResult(
  channel: NotificationChannelDescriptor,
  detail: string,
): ChannelDeliveryResult {
  return {
    ok: false,
    channelId: channel.id,
    channelType: channel.channelType,
    chunksSent: 0,
    errorCode: 'INVALID_CONFIG',
    errorMessage: detail,
  };
}

// ---------------------------------------------------------------------------
// Built-in Channel Senders
// ---------------------------------------------------------------------------

const sendTelegram: ChannelSender = async (channel, message, opts) => {
  const botToken = readNonEmptyString(channel.config, 'botToken');
  const rawChatId = channel.config.chatId;
  const chatId =
    typeof rawChatId === 'string' && rawChatId.trim().length > 0
      ? rawChatId.trim()
      : typeof rawChatId === 'number' && Number.isFinite(rawChatId)
        ? String(rawChatId)
        : null;

  if (!botToken || !chatId) {
    return invalidConfigResult(channel, 'Telegram channel requires non-empty botToken and chatId');
  }
  if (!/^[A-Za-z0-9:_-]+$/.test(botToken)) {
    return invalidConfigResult(channel, 'Telegram botToken contains invalid characters');
  }

  const rawBaseUrl = readNonEmptyString(channel.config, 'apiBaseUrl') ?? 'https://api.telegram.org';
  const secrets = [botToken, ...extractUrlSecrets(rawBaseUrl)];

  let endpoint: string;
  try {
    const parsedBase = assertSafePublicUrl(rawBaseUrl);
    if (parsedBase.search.length > 0 || parsedBase.hash.length > 0) {
      return invalidConfigResult(
        channel,
        'Telegram apiBaseUrl must not contain query parameters or fragments',
      );
    }
    const basePath = parsedBase.pathname.replace(/\/+$/, '');
    const endpointUrl = new URL(parsedBase.origin);
    endpointUrl.pathname = `${basePath}/bot${botToken}/sendMessage`;
    endpoint = endpointUrl.toString();
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: classifyErrorCode(err),
      errorMessage: scrubChannelError(err, secrets),
    };
  }

  const rawParseMode = readNonEmptyString(channel.config, 'parseMode');
  const lowerParseMode = rawParseMode?.toLowerCase();
  const isExplicitPlain = lowerParseMode === 'text' || lowerParseMode === 'plain';
  const useRichHtml =
    !isExplicitPlain &&
    (lowerParseMode === 'html' || (!rawParseMode && Boolean(message.richReport)));
  const effectiveParseMode = isExplicitPlain
    ? undefined
    : useRichHtml
      ? 'HTML'
      : (rawParseMode ?? undefined);

  const disableNotification =
    typeof channel.config.disableNotification === 'boolean'
      ? channel.config.disableNotification
      : undefined;
  const messageThreadId =
    typeof channel.config.messageThreadId === 'number' &&
    Number.isInteger(channel.config.messageThreadId)
      ? channel.config.messageThreadId
      : undefined;

  const chunks = useRichHtml
    ? renderTelegramHtmlMessages(message, opts.nowMs)
    : splitMessageByLimit(formatFullText(message), TELEGRAM_MAX_CHARS, 'chars');
  let chunksSent = 0;
  let lastStatus: number | undefined;

  for (const chunk of chunks) {
    const payload: Record<string, unknown> = {
      chat_id: chatId,
      text: chunk,
    };
    if (effectiveParseMode) {
      payload.parse_mode = effectiveParseMode;
    }
    if (disableNotification !== undefined) {
      payload.disable_notification = disableNotification;
    }
    if (messageThreadId !== undefined) {
      payload.message_thread_id = messageThreadId;
    }

    try {
      const { response, bodyText } = await safeFetchWithRedirects(endpoint, {
        maxBytes: MAX_RESPONSE_BYTES,
        timeoutMs: opts.timeoutMs,
        maxRedirects: 0,
        fetchImpl: opts.fetchImpl,
        init: {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(payload),
        },
      });
      lastStatus = response.status;
      const bodyJson = tryParseJsonObject(bodyText);

      if (!response.ok || (bodyJson && bodyJson.ok === false)) {
        const desc =
          typeof bodyJson?.description === 'string'
            ? bodyJson.description
            : bodyText || `HTTP ${response.status}`;
        return {
          ok: false,
          channelId: channel.id,
          channelType: channel.channelType,
          httpStatus: response.status,
          chunksSent,
          errorCode: `HTTP_${response.status}`,
          errorMessage: scrubChannelError(`Telegram API error (${response.status}): ${desc}`, secrets),
        };
      }
      chunksSent += 1;
    } catch (err) {
      return {
        ok: false,
        channelId: channel.id,
        channelType: channel.channelType,
        httpStatus: lastStatus,
        chunksSent,
        errorCode: classifyErrorCode(err),
        errorMessage: scrubChannelError(err, secrets),
      };
    }
  }

  return {
    ok: true,
    channelId: channel.id,
    channelType: channel.channelType,
    httpStatus: lastStatus,
    chunksSent,
  };
};

const sendFeishu: ChannelSender = async (channel, message, opts) => {
  const webhookUrl = readNonEmptyString(channel.config, 'webhookUrl');
  if (!webhookUrl) {
    return invalidConfigResult(channel, 'Feishu channel requires non-empty webhookUrl');
  }
  const secret = readNonEmptyString(channel.config, 'secret');
  const secrets = [...extractUrlSecrets(webhookUrl), ...(secret ? [secret] : [])];

  try {
    assertSafePublicUrl(webhookUrl);
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: classifyErrorCode(err),
      errorMessage: scrubChannelError(err, secrets),
    };
  }

  const msgType = channel.config.msgType === 'text' ? 'text' : 'interactive';
  const payload: Record<string, unknown> =
    msgType === 'text'
      ? {
          msg_type: 'text',
          content: {
            text: formatFullText(message),
          },
        }
      : renderFeishuInteractiveCard(message, opts.nowMs);

  if (secret) {
    const timestamp = String(Math.floor(opts.nowMs / 1000));
    payload.timestamp = timestamp;
    payload.sign = await computeFeishuSign(timestamp, secret);
  }

  try {
    const { response, bodyText } = await safeFetchWithRedirects(webhookUrl, {
      maxBytes: MAX_RESPONSE_BYTES,
      timeoutMs: opts.timeoutMs,
      maxRedirects: MAX_WEBHOOK_REDIRECTS,
      fetchImpl: opts.fetchImpl,
      init: {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      },
    });

    const bodyJson = tryParseJsonObject(bodyText);
    const appCode =
      typeof bodyJson?.code === 'number'
        ? bodyJson.code
        : typeof bodyJson?.StatusCode === 'number'
          ? bodyJson.StatusCode
          : 0;

    if (!response.ok || appCode !== 0) {
      const desc =
        typeof bodyJson?.msg === 'string'
          ? bodyJson.msg
          : typeof bodyJson?.StatusMessage === 'string'
            ? bodyJson.StatusMessage
            : bodyText || `HTTP ${response.status}`;
      return {
        ok: false,
        channelId: channel.id,
        channelType: channel.channelType,
        httpStatus: response.status,
        chunksSent: 0,
        errorCode: !response.ok ? `HTTP_${response.status}` : `FEISHU_${appCode}`,
        errorMessage: scrubChannelError(`Feishu webhook error: ${desc}`, secrets),
      };
    }

    return {
      ok: true,
      channelId: channel.id,
      channelType: channel.channelType,
      httpStatus: response.status,
      chunksSent: 1,
    };
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: classifyErrorCode(err),
      errorMessage: scrubChannelError(err, secrets),
    };
  }
};

const sendWeCom: ChannelSender = async (channel, message, opts) => {
  const webhookUrl = readNonEmptyString(channel.config, 'webhookUrl');
  if (!webhookUrl) {
    return invalidConfigResult(channel, 'WeCom channel requires non-empty webhookUrl');
  }
  const msgType = channel.config.msgType === 'markdown' ? 'markdown' : 'text';
  const secrets = extractUrlSecrets(webhookUrl);

  try {
    assertSafePublicUrl(webhookUrl);
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: classifyErrorCode(err),
      errorMessage: scrubChannelError(err, secrets),
    };
  }

  const chunks =
    msgType === 'markdown' && message.richReport
      ? renderWeComMarkdownMessages(message, opts.nowMs)
      : splitMessageByLimit(formatFullText(message), WECOM_MAX_BYTES, 'bytes');
  let chunksSent = 0;
  let lastStatus: number | undefined;

  for (const chunk of chunks) {
    const payload =
      msgType === 'markdown'
        ? { msgtype: 'markdown', markdown: { content: chunk } }
        : { msgtype: 'text', text: { content: chunk } };

    try {
      const { response, bodyText } = await safeFetchWithRedirects(webhookUrl, {
        maxBytes: MAX_RESPONSE_BYTES,
        timeoutMs: opts.timeoutMs,
        maxRedirects: MAX_WEBHOOK_REDIRECTS,
        fetchImpl: opts.fetchImpl,
        init: {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(payload),
        },
      });
      lastStatus = response.status;
      const bodyJson = tryParseJsonObject(bodyText);
      const errcode = typeof bodyJson?.errcode === 'number' ? bodyJson.errcode : 0;

      if (!response.ok || errcode !== 0) {
        const desc =
          typeof bodyJson?.errmsg === 'string'
            ? bodyJson.errmsg
            : bodyText || `HTTP ${response.status}`;
        return {
          ok: false,
          channelId: channel.id,
          channelType: channel.channelType,
          httpStatus: response.status,
          chunksSent,
          errorCode: !response.ok ? `HTTP_${response.status}` : `WECOM_${errcode}`,
          errorMessage: scrubChannelError(`WeCom webhook error: ${desc}`, secrets),
        };
      }
      chunksSent += 1;
    } catch (err) {
      return {
        ok: false,
        channelId: channel.id,
        channelType: channel.channelType,
        httpStatus: lastStatus,
        chunksSent,
        errorCode: classifyErrorCode(err),
        errorMessage: scrubChannelError(err, secrets),
      };
    }
  }

  return {
    ok: true,
    channelId: channel.id,
    channelType: channel.channelType,
    httpStatus: lastStatus,
    chunksSent,
  };
};

const sendPushPlus: ChannelSender = async (channel, message, opts) => {
  const token = readNonEmptyString(channel.config, 'token');
  if (!token) {
    return invalidConfigResult(channel, 'PushPlus channel requires non-empty token');
  }
  const apiUrl = readNonEmptyString(channel.config, 'apiUrl') ?? 'https://www.pushplus.plus/send';
  const template = readNonEmptyString(channel.config, 'template') ?? 'txt';
  const topic = readNonEmptyString(channel.config, 'topic');
  const ppChannel = readNonEmptyString(channel.config, 'channel');
  const secrets = [token];

  try {
    assertSafePublicUrl(apiUrl);
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: classifyErrorCode(err),
      errorMessage: scrubChannelError(err, secrets),
    };
  }

  const templateLower = template.toLowerCase();
  const renderedContent =
    message.richReport && templateLower === 'html'
      ? renderEmailHtmlReport(message, opts.nowMs)
      : message.richReport && templateLower === 'markdown'
        ? renderRichMarkdownReport(message, opts.nowMs)
        : message.content;

  const payload: Record<string, unknown> = {
    token,
    title: message.title,
    content: renderedContent,
    template,
  };
  if (topic) payload.topic = topic;
  if (ppChannel) payload.channel = ppChannel;

  try {
    const { response, bodyText } = await safeFetchWithRedirects(apiUrl, {
      maxBytes: MAX_RESPONSE_BYTES,
      timeoutMs: opts.timeoutMs,
      maxRedirects: 0,
      fetchImpl: opts.fetchImpl,
      init: {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      },
    });
    const bodyJson = tryParseJsonObject(bodyText);
    const code = typeof bodyJson?.code === 'number' ? bodyJson.code : 200;

    if (!response.ok || code !== 200) {
      const desc =
        typeof bodyJson?.msg === 'string' ? bodyJson.msg : bodyText || `HTTP ${response.status}`;
      return {
        ok: false,
        channelId: channel.id,
        channelType: channel.channelType,
        httpStatus: response.status,
        chunksSent: 0,
        errorCode: !response.ok ? `HTTP_${response.status}` : `PUSHPLUS_${code}`,
        errorMessage: scrubChannelError(`PushPlus API error: ${desc}`, secrets),
      };
    }

    return {
      ok: true,
      channelId: channel.id,
      channelType: channel.channelType,
      httpStatus: response.status,
      chunksSent: 1,
    };
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: classifyErrorCode(err),
      errorMessage: scrubChannelError(err, secrets),
    };
  }
};

const sendEmailCf: ChannelSender = async (channel, message, opts) => {
  const from = readNonEmptyString(channel.config, 'from');
  const recipients = readRecipients(channel.config.to);
  if (!from || recipients.length === 0) {
    return invalidConfigResult(channel, 'email_cf channel requires non-empty from and to');
  }
  if (!opts.emailBinding || typeof opts.emailBinding.send !== 'function') {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: 'EMAIL_BINDING_UNAVAILABLE',
      errorMessage: 'Cloudflare Email Service binding is not configured',
    };
  }

  const subject = formatEmailSubject(channel.config, message.title);
  const emailPayload = {
    from,
    to: recipients.length === 1 ? recipients[0] : recipients,
    subject,
    text: message.content,
    html: renderEmailHtmlReport(message, opts.nowMs),
  };

  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      opts.emailBinding.send(emailPayload),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`Email binding send timed out after ${opts.timeoutMs}ms`));
        }, opts.timeoutMs);
      }),
    ]);

    return {
      ok: true,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 1,
    };
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: classifyErrorCode(err),
      errorMessage: scrubChannelError(err, []),
    };
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
};

const sendEmailResend: ChannelSender = async (channel, message, opts) => {
  const apiKey = readNonEmptyString(channel.config, 'apiKey');
  const from = readNonEmptyString(channel.config, 'from');
  const recipients = readRecipients(channel.config.to);
  if (!apiKey || !from || recipients.length === 0) {
    return invalidConfigResult(
      channel,
      'email_resend channel requires non-empty apiKey, from, and to',
    );
  }

  const subject = formatEmailSubject(channel.config, message.title);
  const secrets = [apiKey];

  try {
    const { response, bodyText } = await safeFetchWithRedirects('https://api.resend.com/emails', {
      maxBytes: MAX_RESPONSE_BYTES,
      timeoutMs: opts.timeoutMs,
      maxRedirects: 0,
      fetchImpl: opts.fetchImpl,
      init: {
        method: 'POST',
        headers: {
          authorization: `Bearer ${apiKey}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          from,
          to: recipients,
          subject,
          text: message.content,
          html: renderEmailHtmlReport(message, opts.nowMs),
        }),
      },
    });

    if (!response.ok) {
      return {
        ok: false,
        channelId: channel.id,
        channelType: channel.channelType,
        httpStatus: response.status,
        chunksSent: 0,
        errorCode: `HTTP_${response.status}`,
        errorMessage: scrubChannelError(
          `Resend API error (${response.status}): ${bodyText || response.statusText}`,
          secrets,
        ),
      };
    }

    return {
      ok: true,
      channelId: channel.id,
      channelType: channel.channelType,
      httpStatus: response.status,
      chunksSent: 1,
    };
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: classifyErrorCode(err),
      errorMessage: scrubChannelError(err, secrets),
    };
  }
};

const sendEmailBrevo: ChannelSender = async (channel, message, opts) => {
  const apiKey = readNonEmptyString(channel.config, 'apiKey');
  const from = readNonEmptyString(channel.config, 'from');
  const fromName = readNonEmptyString(channel.config, 'fromName');
  const recipients = readRecipients(channel.config.to);
  if (!apiKey || !from || recipients.length === 0) {
    return invalidConfigResult(
      channel,
      'email_brevo channel requires non-empty apiKey, from, and to',
    );
  }

  const subject = formatEmailSubject(channel.config, message.title);
  const secrets = [apiKey];

  try {
    const { response, bodyText } = await safeFetchWithRedirects(
      'https://api.brevo.com/v3/smtp/email',
      {
        maxBytes: MAX_RESPONSE_BYTES,
        timeoutMs: opts.timeoutMs,
        maxRedirects: 0,
        fetchImpl: opts.fetchImpl,
        init: {
          method: 'POST',
          headers: {
            'api-key': apiKey,
            'content-type': 'application/json',
            accept: 'application/json',
          },
          body: JSON.stringify({
            sender: fromName ? { email: from, name: fromName } : { email: from },
            to: recipients.map((email) => ({ email })),
            subject,
            textContent: message.content,
            htmlContent: renderEmailHtmlReport(message, opts.nowMs),
          }),
        },
      },
    );

    if (!response.ok) {
      return {
        ok: false,
        channelId: channel.id,
        channelType: channel.channelType,
        httpStatus: response.status,
        chunksSent: 0,
        errorCode: `HTTP_${response.status}`,
        errorMessage: scrubChannelError(
          `Brevo API error (${response.status}): ${bodyText || response.statusText}`,
          secrets,
        ),
      };
    }

    return {
      ok: true,
      channelId: channel.id,
      channelType: channel.channelType,
      httpStatus: response.status,
      chunksSent: 1,
    };
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: classifyErrorCode(err),
      errorMessage: scrubChannelError(err, secrets),
    };
  }
};

const ALLOWED_WEBHOOK_METHODS = new Set(['POST', 'PUT', 'PATCH', 'GET']);
const SENSITIVE_HEADER_NAME_RE = /auth|token|key|secret|cookie|sign/i;
const AUTH_SCHEME_VALUE_RE = /^(?:Bearer|Basic|Token|ApiKey)\s+(.+)$/i;

function assertByteStringHeaderValue(name: string, val: string): void {
  for (let i = 0; i < val.length; i += 1) {
    const code = val.charCodeAt(i);
    if (code > 0xff || code === 0x00) {
      throw new TypeError(`Header "${name}" value contains non-Latin-1/NUL characters`);
    }
  }
}

function trackSensitiveHeaderSecret(
  headerName: string,
  val: string,
  secrets: string[],
  forceSensitive = false,
): void {
  if ((!forceSensitive && !SENSITIVE_HEADER_NAME_RE.test(headerName)) || val.length < 4) {
    return;
  }
  secrets.push(val);
  const schemeMatch = AUTH_SCHEME_VALUE_RE.exec(val.trim());
  const bareCredential = schemeMatch?.[1]?.trim();
  if (bareCredential && bareCredential.length >= 4) {
    secrets.push(bareCredential);
  }
}

function applyConfiguredHeaders(
  headers: Headers,
  rawHeaders: unknown,
  secrets: string[],
  transformValue?: (val: string) => string,
): void {
  if (!rawHeaders || typeof rawHeaders !== 'object' || Array.isArray(rawHeaders)) {
    return;
  }
  for (const [hKey, hVal] of Object.entries(rawHeaders as Record<string, unknown>)) {
    if (typeof hVal !== 'string') {
      continue;
    }
    const baseVal = transformValue ? transformValue(hVal) : hVal;
    const sanitizedVal = baseVal.replace(/[\r\n]+/g, ' ');
    trackSensitiveHeaderSecret(hKey, sanitizedVal, secrets);
    assertByteStringHeaderValue(hKey, sanitizedVal);
    headers.set(hKey, sanitizedVal);
  }
}

const sendGenericWebhook: ChannelSender = async (channel, message, opts) => {
  const url = readNonEmptyString(channel.config, 'url');
  if (!url) {
    return invalidConfigResult(channel, 'Generic webhook channel requires non-empty url');
  }

  const rawMethod = (readNonEmptyString(channel.config, 'method') ?? 'POST').toUpperCase();
  const method = ALLOWED_WEBHOOK_METHODS.has(rawMethod) ? rawMethod : 'POST';

  const secrets = [...extractUrlSecrets(url)];

  try {
    assertSafePublicUrl(url);
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: classifyErrorCode(err),
      errorMessage: scrubChannelError(err, secrets),
    };
  }

  const templateVars: Record<string, string | number | boolean | null | undefined> = {
    ...(message.templateVars ?? {}),
    title: message.title,
    content: message.content,
    message: message.content,
    alertType: message.alertType ?? 'node_result',
    severity: message.severity ?? 'info',
  };

  // Ensure V0.2.1 {{node.*}} placeholders resolve whether caller passed flat or prefixed keys
  const nodeAliasPairs: ReadonlyArray<[string, string]> = [
    ['node.id', 'nodeId'],
    ['node.name', 'nodeName'],
    ['node.host', 'host'],
    ['node.port', 'port'],
    ['node.status', 'status'],
    ['node.statusLabel', 'statusLabel'],
    ['node.gfwBlockScope', 'gfwBlockScope'],
    ['node.gfwBlockScopeLabel', 'gfwBlockScopeLabel'],
    ['node.remediationHint', 'remediationHint'],
    ['node.ipProtocol', 'ipProtocol'],
    ['node.ipProtocolLabel', 'ipProtocolLabel'],
    ['node.cnLatencySummary', 'cnLatencySummary'],
    ['node.explanation', 'explanation'],
  ];
  for (const [prefixed, flat] of nodeAliasPairs) {
    const hasPrefixed = Object.prototype.hasOwnProperty.call(templateVars, prefixed);
    const hasFlat = Object.prototype.hasOwnProperty.call(templateVars, flat);
    if (!hasPrefixed && hasFlat) {
      templateVars[prefixed] = templateVars[flat];
    } else if (hasPrefixed && !hasFlat) {
      templateVars[flat] = templateVars[prefixed];
    }
  }

  const headers = new Headers();
  let configuredContentType = 'application/json';
  try {
    applyConfiguredHeaders(headers, channel.config.headers, secrets, (hVal) =>
      renderRestrictedTemplate(hVal, templateVars),
    );

    configuredContentType =
      headers.get('content-type') ??
      readNonEmptyString(channel.config, 'contentType') ??
      'application/json';
    if (method !== 'GET' && !headers.has('content-type')) {
      assertByteStringHeaderValue('content-type', configuredContentType);
      headers.set('content-type', configuredContentType);
    }
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: 'INVALID_CONFIG',
      errorMessage: scrubChannelError(
        `Invalid webhook header configuration: ${err instanceof Error ? err.message : String(err)}`,
        secrets,
      ),
    };
  }

  let body: string | undefined;
  if (method !== 'GET') {
    const bodyTemplate =
      typeof channel.config.bodyTemplate === 'string' && channel.config.bodyTemplate.length > 0
        ? channel.config.bodyTemplate
        : null;
    if (bodyTemplate !== null) {
      const isJson = configuredContentType.toLowerCase().includes('json');
      body = renderRestrictedTemplate(bodyTemplate, templateVars, { jsonEscape: isJson });
    } else {
      body = JSON.stringify({
        title: message.title,
        content: message.content,
        alertType: message.alertType ?? 'node_result',
        severity: message.severity ?? 'info',
        ...(message.templateVars ?? {}),
      });
    }
  }

  try {
    const { response, bodyText } = await safeFetchWithRedirects(url, {
      maxBytes: MAX_RESPONSE_BYTES,
      timeoutMs: opts.timeoutMs,
      maxRedirects: MAX_WEBHOOK_REDIRECTS,
      fetchImpl: opts.fetchImpl,
      init: {
        method,
        headers,
        body,
      },
    });

    if (!response.ok) {
      return {
        ok: false,
        channelId: channel.id,
        channelType: channel.channelType,
        httpStatus: response.status,
        chunksSent: 0,
        errorCode: `HTTP_${response.status}`,
        errorMessage: scrubChannelError(
          `Webhook error (${response.status}): ${bodyText || response.statusText}`,
          secrets,
        ),
      };
    }

    return {
      ok: true,
      channelId: channel.id,
      channelType: channel.channelType,
      httpStatus: response.status,
      chunksSent: 1,
    };
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: classifyErrorCode(err),
      errorMessage: scrubChannelError(err, secrets),
    };
  }
};

const APPRISE_TYPES = new Set(['info', 'success', 'warning', 'failure']);
const APPRISE_FORMATS = new Set(['text', 'markdown', 'html']);
const APPRISE_GENERIC_PATH_SEGMENTS = new Set(['notify', 'apprise', 'api', 'v1', 'v2', 'send']);

function readAppriseUrls(raw: unknown): string[] {
  if (typeof raw === 'string') {
    return raw
      .split(/[\r\n,]+/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }
  if (Array.isArray(raw)) {
    return raw
      .filter((v): v is string => typeof v === 'string')
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }
  return [];
}

function extractAppriseEndpointSecrets(endpointUrl: string): string[] {
  const out = [...extractUrlSecrets(endpointUrl)];
  try {
    const parsed = new URL(endpointUrl);
    for (const seg of parsed.pathname.split('/')) {
      const trimmed = seg.trim();
      if (trimmed.length >= 6 && !APPRISE_GENERIC_PATH_SEGMENTS.has(trimmed.toLowerCase())) {
        out.push(trimmed);
      }
    }
  } catch {
    // ignore malformed URL
  }
  return out;
}

function extractAppriseTargetSecrets(targetUrl: string): string[] {
  const out: string[] = [targetUrl];
  const schemeSep = targetUrl.indexOf('://');
  if (schemeSep !== -1) {
    const remainder = targetUrl.slice(schemeSep + 3);
    if (remainder.length >= 4) {
      out.push(remainder);
    }
    for (const token of remainder.split(/[/?&#@=]+/)) {
      const trimmed = token.trim();
      if (trimmed.length >= 6) {
        out.push(trimmed);
      }
      if (trimmed.includes(':')) {
        for (const sub of trimmed.split(':')) {
          const subTrimmed = sub.trim();
          if (subTrimmed.length >= 6) {
            out.push(subTrimmed);
          }
        }
      }
    }
  }
  return out;
}

function defaultAppriseType(message: NotificationMessage): string {
  if (message.alertType === 'recovery') {
    return 'success';
  }
  if (message.severity === 'critical') {
    return 'failure';
  }
  if (message.severity === 'warning') {
    return 'warning';
  }
  return 'info';
}

const sendApprise: ChannelSender = async (channel, message, opts) => {
  const endpointUrl =
    readNonEmptyString(channel.config, 'url') ??
    readNonEmptyString(channel.config, 'appriseUrl') ??
    readNonEmptyString(channel.config, 'baseUrl');
  if (!endpointUrl) {
    return invalidConfigResult(
      channel,
      'Apprise channel requires non-empty url (or appriseUrl / baseUrl)',
    );
  }

  const parsedUrls = readAppriseUrls(channel.config.urls);
  const secrets: string[] = [...extractAppriseEndpointSecrets(endpointUrl)];
  for (const targetUrl of parsedUrls) {
    secrets.push(...extractAppriseTargetSecrets(targetUrl));
  }

  try {
    assertSafePublicUrl(endpointUrl);
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: classifyErrorCode(err),
      errorMessage: scrubChannelError(err, secrets),
    };
  }

  const headers = new Headers();
  try {
    applyConfiguredHeaders(headers, channel.config.headers, secrets);

    const authHeader = readNonEmptyString(channel.config, 'authHeader');
    if (authHeader && !headers.has('authorization')) {
      const cleanedAuth = authHeader.replace(/[\r\n]+/g, ' ');
      trackSensitiveHeaderSecret('authorization', cleanedAuth, secrets, true);
      assertByteStringHeaderValue('authorization', cleanedAuth);
      headers.set('authorization', cleanedAuth);
    }

    if (!headers.has('content-type')) {
      headers.set('content-type', 'application/json');
    }
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: 'INVALID_CONFIG',
      errorMessage: scrubChannelError(
        `Invalid Apprise header configuration: ${err instanceof Error ? err.message : String(err)}`,
        secrets,
      ),
    };
  }

  const rawType = readNonEmptyString(channel.config, 'type')?.toLowerCase();
  const notifyType = rawType && APPRISE_TYPES.has(rawType) ? rawType : defaultAppriseType(message);

  const rawFormat = readNonEmptyString(channel.config, 'format')?.toLowerCase();
  const notifyFormat = rawFormat && APPRISE_FORMATS.has(rawFormat) ? rawFormat : 'text';

  let tagValue: string | string[] | undefined;
  if (typeof channel.config.tag === 'string' && channel.config.tag.trim().length > 0) {
    tagValue = channel.config.tag.trim();
  } else if (Array.isArray(channel.config.tag)) {
    const cleanedTags = channel.config.tag
      .filter((t): t is string => typeof t === 'string')
      .map((t) => t.trim())
      .filter((t) => t.length > 0);
    if (cleanedTags.length > 0) {
      tagValue = cleanedTags;
    }
  }

  const renderedBody =
    message.richReport && notifyFormat === 'html'
      ? renderEmailHtmlReport(message, opts.nowMs)
      : message.richReport && notifyFormat === 'markdown'
        ? renderRichMarkdownReport(message, opts.nowMs)
        : message.content;

  const payload: Record<string, unknown> = {
    title: message.title,
    body: renderedBody,
    type: notifyType,
    format: notifyFormat,
  };
  if (parsedUrls.length > 0) {
    payload.urls = parsedUrls;
  }
  if (tagValue !== undefined) {
    payload.tag = tagValue;
  }

  try {
    const { response, bodyText } = await safeFetchWithRedirects(endpointUrl, {
      maxBytes: MAX_RESPONSE_BYTES,
      timeoutMs: opts.timeoutMs,
      maxRedirects: MAX_WEBHOOK_REDIRECTS,
      fetchImpl: opts.fetchImpl,
      init: {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
      },
    });

    if (!response.ok) {
      return {
        ok: false,
        channelId: channel.id,
        channelType: channel.channelType,
        httpStatus: response.status,
        chunksSent: 0,
        errorCode: `HTTP_${response.status}`,
        errorMessage: scrubChannelError(
          `Apprise API error (${response.status}): ${bodyText || response.statusText}`,
          secrets,
        ),
      };
    }

    return {
      ok: true,
      channelId: channel.id,
      channelType: channel.channelType,
      httpStatus: response.status,
      chunksSent: 1,
    };
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: classifyErrorCode(err),
      errorMessage: scrubChannelError(err, secrets),
    };
  }
};

// ---------------------------------------------------------------------------
// Extensible Channel Sender Registry
// ---------------------------------------------------------------------------

const CHANNEL_SENDERS = new Map<string, ChannelSender>([
  ['telegram', sendTelegram],
  ['feishu', sendFeishu],
  ['wecom', sendWeCom],
  ['pushplus', sendPushPlus],
  ['email_cf', sendEmailCf],
  ['email_resend', sendEmailResend],
  ['email_brevo', sendEmailBrevo],
  ['webhook', sendGenericWebhook],
  ['apprise', sendApprise],
]);

export function registerChannelSender(channelType: string, sender: ChannelSender): void {
  const key = channelType.trim().toLowerCase();
  if (!key) {
    throw new Error('channelType must be a non-empty string');
  }
  CHANNEL_SENDERS.set(key, sender);
}

export function getChannelSender(channelType: string): ChannelSender | undefined {
  return CHANNEL_SENDERS.get(channelType.trim().toLowerCase());
}

/**
 * Dispatches a rendered notification message to the target channel adapter, enforcing
 * per-request timeouts (<= 10s), SSRF/redirect guards, platform chunk limits, and error scrubbing.
 */
export async function sendNotificationToChannel(
  channel: NotificationChannelDescriptor,
  message: NotificationMessage,
  opts?: ChannelSendOptions,
): Promise<ChannelDeliveryResult> {
  const sender = getChannelSender(channel.channelType);
  if (!sender) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: 'UNSUPPORTED_CHANNEL',
      errorMessage: `Unsupported notification channel type: ${channel.channelType}`,
    };
  }

  const rawTimeout = opts?.timeoutMs ?? DEFAULT_CHANNEL_TIMEOUT_MS;
  const timeoutMs =
    Number.isFinite(rawTimeout) && rawTimeout > 0
      ? Math.min(MAX_CHANNEL_TIMEOUT_MS, Math.floor(rawTimeout))
      : DEFAULT_CHANNEL_TIMEOUT_MS;

  const nowMs = opts?.nowMs ?? Date.now();

  try {
    return await sender(channel, message, {
      fetchImpl: opts?.fetchImpl,
      emailBinding: opts?.emailBinding,
      nowMs,
      timeoutMs,
    });
  } catch (err) {
    return {
      ok: false,
      channelId: channel.id,
      channelType: channel.channelType,
      chunksSent: 0,
      errorCode: classifyErrorCode(err),
      errorMessage: scrubChannelError(err, []),
    };
  }
}
