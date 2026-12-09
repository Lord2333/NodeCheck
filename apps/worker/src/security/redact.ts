export const REDACTED = '[REDACTED]';
const URL_QUERY_REDACTED = 'REDACTED';
const MAX_DEPTH = 20;

const SENSITIVE_SINGLE_SEGMENTS = new Set([
  'auth',
  'apikey',
  'token',
  'sign',
  'signature',
  'authorization',
  'password',
  'passwd',
  'passphrase',
  'pwd',
  'secret',
  'uuid',
  'cookie',
  'credentials',
  'credential',
  'hmac',
]);

const SENSITIVE_COMPOUND_SUFFIXES = [
  'token',
  'secret',
  'password',
  'passwd',
  'passphrase',
  'signature',
  'authorization',
  'cookie',
  'credentials',
  'credential',
  'uuid',
] as const;

const SENSITIVE_KEY_QUALIFIERS = new Set([
  'api',
  'private',
  'secret',
  'master',
  'signing',
  'encryption',
  'auth',
  'access',
  'session',
  'webhook',
]);

const EXTRA_SENSITIVE_QUERY_PARAMS = new Set(['key', 'auth', 'pass', 'pwd']);

const URI_IN_TEXT_RE = /(?<![a-zA-Z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]{0,31}:\/\/[^\s"'<>`]+/g;
const RAW_URI_USERINFO_RE = /^([a-zA-Z][a-zA-Z0-9+.-]{0,31}:\/\/)([^/\s?#]+)@/;
const RAW_QUERY_PARAM_RE = /([?&#])([A-Za-z0-9_.-]+)=([^&#\s"'<>`)\]}]+)/g;
const BEARER_OR_BASIC_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{3,}/gi;

function splitKeySegments(key: string): string[] {
  const expanded = key
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2');
  return expanded
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((segment) => segment.length > 0);
}

function isSensitiveKey(key: string): boolean {
  const segments = splitKeySegments(key);
  if (segments.length === 0) {
    return false;
  }

  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i]!;
    if (SENSITIVE_SINGLE_SEGMENTS.has(seg)) {
      return true;
    }
    if (SENSITIVE_COMPOUND_SUFFIXES.some((suffix) => seg.endsWith(suffix))) {
      return true;
    }
    if (seg === 'key' && i > 0 && SENSITIVE_KEY_QUALIFIERS.has(segments[i - 1]!)) {
      return true;
    }
    if (seg.endsWith('key') && seg.length > 3) {
      const prefix = seg.slice(0, -3);
      for (const qualifier of SENSITIVE_KEY_QUALIFIERS) {
        if (prefix === qualifier || prefix.endsWith(qualifier)) {
          return true;
        }
      }
    }
  }

  return false;
}

function isSensitiveQueryParam(name: string): boolean {
  if (isSensitiveKey(name)) {
    return true;
  }
  return EXTRA_SENSITIVE_QUERY_PARAMS.has(name.toLowerCase());
}

function redactSearchParams(raw: string): { text: string; mutated: boolean } {
  const params = new URLSearchParams(raw);
  const nextParams = new URLSearchParams();
  let mutated = false;

  for (const [key, val] of params.entries()) {
    if (isSensitiveQueryParam(key)) {
      nextParams.append(key, URL_QUERY_REDACTED);
      mutated = true;
    } else {
      nextParams.append(key, val);
    }
  }

  return { text: nextParams.toString(), mutated };
}

function redactRawUriUserinfo(uri: string): string {
  return uri.replace(RAW_URI_USERINFO_RE, (_match, scheme: string, userinfo: string) =>
    userinfo.includes(':')
      ? `${scheme}${URL_QUERY_REDACTED}:${URL_QUERY_REDACTED}@`
      : `${scheme}${URL_QUERY_REDACTED}@`,
  );
}

function redactRawQueryParams(text: string): string {
  return text.replace(RAW_QUERY_PARAM_RE, (full, sep: string, key: string, rawVal: string) => {
    if (!isSensitiveQueryParam(key)) {
      return full;
    }
    let val = rawVal;
    let trailing = '';
    while (val.length > 0 && /[.,;:!?]$/.test(val)) {
      trailing = val.slice(-1) + trailing;
      val = val.slice(0, -1);
    }
    if (val.length === 0) {
      return full;
    }
    return `${sep}${key}=${URL_QUERY_REDACTED}${trailing}`;
  });
}

function redactUrl(rawUrl: string): string {
  // Trim common trailing punctuation when URL is embedded in prose or Error messages.
  let core = rawUrl;
  let suffix = '';
  while (core.length > 0 && /[.,;:!?)\]]$/.test(core)) {
    const last = core.slice(-1);
    if (last === ')' && core.includes('(')) {
      break;
    }
    if (last === ']' && core.includes('[')) {
      break;
    }
    suffix = last + suffix;
    core = core.slice(0, -1);
  }

  let parsed: URL;
  try {
    parsed = new URL(core);
  } catch {
    return `${redactRawQueryParams(redactRawUriUserinfo(core))}${suffix}`;
  }

  if (parsed.password) {
    parsed.password = URL_QUERY_REDACTED;
  }
  if (parsed.username) {
    parsed.username = URL_QUERY_REDACTED;
  }

  if (parsed.search) {
    const { text, mutated } = redactSearchParams(parsed.search);
    if (mutated) {
      parsed.search = text;
    }
  }

  if (parsed.hash.length > 1 && parsed.hash.includes('=')) {
    const { text, mutated } = redactSearchParams(parsed.hash.slice(1));
    if (mutated) {
      parsed.hash = `#${text}`;
    }
  }

  return `${parsed.toString()}${suffix}`;
}

function redactString(value: string): string {
  let out = value;
  if (out.includes('://')) {
    out = out.replace(URI_IN_TEXT_RE, (match) => redactUrl(match));
  }
  if (out.includes('=')) {
    out = redactRawQueryParams(out);
  }
  out = out.replace(BEARER_OR_BASIC_RE, `$1 ${REDACTED}`);
  return out;
}

function redactValue(value: unknown, ancestors: Set<object>, depth: number): unknown {
  if (value === null || value === undefined) {
    return value;
  }

  if (typeof value === 'string') {
    return redactString(value);
  }

  if (typeof value !== 'object') {
    return value;
  }

  if (value instanceof URL) {
    return redactUrl(value.toString());
  }

  if (value instanceof Date) {
    return new Date(value.getTime());
  }

  if (value instanceof RegExp) {
    return value.toString();
  }

  if (value instanceof ArrayBuffer) {
    return `[Binary ${value.byteLength}B]`;
  }

  if (ArrayBuffer.isView(value)) {
    return `[Binary ${value.byteLength}B]`;
  }

  if (depth >= MAX_DEPTH) {
    return '[MaxDepth]';
  }

  if (ancestors.has(value)) {
    return '[Circular]';
  }

  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => redactValue(item, ancestors, depth + 1));
    }

    if (value instanceof Headers) {
      const out: Record<string, string> = {};
      value.forEach((headerVal, headerKey) => {
        out[headerKey] = isSensitiveKey(headerKey) ? REDACTED : redactString(headerVal);
      });
      return out;
    }

    if (value instanceof URLSearchParams) {
      const out: Record<string, string | string[]> = {};
      for (const key of new Set(value.keys())) {
        const vals = value.getAll(key);
        const mapped = isSensitiveQueryParam(key)
          ? vals.map(() => REDACTED)
          : vals.map((v) => redactString(v));
        out[key] = mapped.length === 1 ? (mapped[0] ?? REDACTED) : mapped;
      }
      return out;
    }

    if (value instanceof Error) {
      const errObj: Record<string, unknown> = {
        name: value.name,
        message: redactString(value.message),
      };
      if (typeof value.stack === 'string') {
        errObj.stack = redactString(value.stack);
      }
      if ('cause' in value && value.cause !== undefined) {
        errObj.cause = redactValue(value.cause, ancestors, depth + 1);
      }
      for (const [k, v] of Object.entries(value)) {
        errObj[k] = isSensitiveKey(k) ? REDACTED : redactValue(v, ancestors, depth + 1);
      }
      return errObj;
    }

    if (value instanceof Map) {
      const out: Record<string, unknown> = {};
      for (const [k, v] of value.entries()) {
        const keyStr = String(k);
        out[keyStr] = isSensitiveKey(keyStr) ? REDACTED : redactValue(v, ancestors, depth + 1);
      }
      return out;
    }

    if (value instanceof Set) {
      return Array.from(value, (item) => redactValue(item, ancestors, depth + 1));
    }

    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = isSensitiveKey(k) ? REDACTED : redactValue(v, ancestors, depth + 1);
    }
    return out;
  } finally {
    ancestors.delete(value);
  }
}

export function redactSensitive(input: unknown): unknown {
  return redactValue(input, new Set<object>(), 0);
}

export interface Logger {
  debug(message: string, meta?: unknown): void;
  info(message: string, meta?: unknown): void;
  warn(message: string, meta?: unknown): void;
  error(message: string, meta?: unknown): void;
}

type LogLevel = 'debug' | 'info' | 'warn' | 'error';

function serializeLogEntry(scope: string, level: LogLevel, message: string, meta?: unknown): string {
  const entry: Record<string, unknown> = {
    ts: new Date().toISOString(),
    level,
    scope,
    message,
  };
  if (meta !== undefined) {
    entry.data = meta;
  }
  const safe = redactSensitive(entry);
  return JSON.stringify(safe, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
}

export function createLogger(scope: string): Logger {
  return {
    debug(message: string, meta?: unknown): void {
      console.log(serializeLogEntry(scope, 'debug', message, meta));
    },
    info(message: string, meta?: unknown): void {
      console.log(serializeLogEntry(scope, 'info', message, meta));
    },
    warn(message: string, meta?: unknown): void {
      console.warn(serializeLogEntry(scope, 'warn', message, meta));
    },
    error(message: string, meta?: unknown): void {
      console.error(serializeLogEntry(scope, 'error', message, meta));
    },
  };
}
