const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const CROSS_ORIGIN_STRIP_HEADERS = ['authorization', 'cookie', 'proxy-authorization'] as const;

export class SsrfBlockedError extends Error {
  constructor(reason: string) {
    super(`SSRF blocked: ${reason}`);
    this.name = 'SsrfBlockedError';
  }
}

export interface SafeFetchOptions {
  maxBytes: number;
  timeoutMs: number;
  maxRedirects: number;
  init?: RequestInit;
  fetchImpl?: typeof fetch;
}

export interface SafeFetchResult {
  response: Response;
  bodyText: string;
}

type Ipv4Octets = readonly [number, number, number, number];
type Ipv6Groups = readonly [number, number, number, number, number, number, number, number];

function parseIpv4Octets(host: string): Ipv4Octets | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) {
    return null;
  }
  const a = Number(match[1]);
  const b = Number(match[2]);
  const c = Number(match[3]);
  const d = Number(match[4]);
  if (a > 255 || b > 255 || c > 255 || d > 255) {
    return null;
  }
  return [a, b, c, d];
}

function getBlockedIpv4Reason(octets: Ipv4Octets): string | null {
  const [a, b, c] = octets;
  if (a === 0) return 'IPv4 0.0.0.0/8 unspecified network';
  if (a === 10) return 'IPv4 10.0.0.0/8 private network';
  if (a === 100 && b >= 64 && b <= 127) return 'IPv4 100.64.0.0/10 CGNAT network';
  if (a === 127) return 'IPv4 127.0.0.0/8 loopback network';
  if (a === 169 && b === 254) return 'IPv4 169.254.0.0/16 link-local/metadata network';
  if (a === 172 && b >= 16 && b <= 31) return 'IPv4 172.16.0.0/12 private network';
  if (a === 192 && b === 0 && c === 0) return 'IPv4 192.0.0.0/24 IETF protocol range';
  if (a === 192 && b === 168) return 'IPv4 192.168.0.0/16 private network';
  if (a === 198 && (b === 18 || b === 19)) return 'IPv4 198.18.0.0/15 benchmark range';
  if (a >= 224 && a <= 239) return 'IPv4 224.0.0.0/4 multicast network';
  if (a >= 240) return 'IPv4 240.0.0.0/4 reserved/broadcast network';
  return null;
}

function parseIpv6Groups(rawHost: string): Ipv6Groups | null {
  let addr = rawHost;
  if (addr.startsWith('[') && addr.endsWith(']')) {
    addr = addr.slice(1, -1);
  }
  if (addr.length === 0 || addr.includes('%')) {
    return null;
  }

  // Convert optional trailing dotted-quad IPv4 (e.g. ::ffff:127.0.0.1) into two 16-bit hex groups.
  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes('.')) {
    const ipv4Part = addr.slice(lastColon + 1);
    const octets = parseIpv4Octets(ipv4Part);
    if (!octets) {
      return null;
    }
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = addr.split('::');
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parseSegmentList = (segment: string): number[] | null => {
    if (segment === '') {
      return [];
    }
    const tokens = segment.split(':');
    const out: number[] = [];
    for (const token of tokens) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(token)) {
        return null;
      }
      out.push(Number.parseInt(token, 16));
    }
    return out;
  };

  let groups: number[];
  if (doubleColonParts.length === 2) {
    const left = parseSegmentList(doubleColonParts[0] ?? '');
    const right = parseSegmentList(doubleColonParts[1] ?? '');
    if (!left || !right || left.length + right.length >= 8) {
      return null;
    }
    const zeroCount = 8 - left.length - right.length;
    groups = [...left, ...new Array<number>(zeroCount).fill(0), ...right];
  } else {
    const parsed = parseSegmentList(doubleColonParts[0] ?? '');
    if (!parsed || parsed.length !== 8) {
      return null;
    }
    groups = parsed;
  }

  return groups as unknown as Ipv6Groups;
}

function getBlockedIpv6Reason(groups: Ipv6Groups): string | null {
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;

  const isZero0To4 = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0;
  if (isZero0To4 && g5 === 0 && g6 === 0 && g7 === 0) {
    return 'IPv6 unspecified address (::)';
  }
  if (isZero0To4 && g5 === 0 && g6 === 0 && g7 === 1) {
    return 'IPv6 loopback address (::1)';
  }
  if (isZero0To4 && g5 === 0xffff) {
    return 'IPv4-mapped IPv6 address (::ffff:0:0/96)';
  }
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) {
    return 'IPv4-translated IPv6 address (::ffff:0:0:0/96)';
  }
  if (isZero0To4 && g5 === 0) {
    return 'IPv6 IPv4-compatible range (::/96)';
  }
  if ((g0 & 0xfe00) === 0xfc00) {
    return 'IPv6 ULA private network (fc00::/7)';
  }
  if ((g0 & 0xffc0) === 0xfe80) {
    return 'IPv6 link-local network (fe80::/10)';
  }
  if ((g0 & 0xffc0) === 0xfec0) {
    return 'IPv6 site-local network (fec0::/10)';
  }
  if ((g0 & 0xff00) === 0xff00) {
    return 'IPv6 multicast network (ff00::/8)';
  }
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) {
    return 'IPv6 discard-only range (100::/64)';
  }

  // NAT64 well-known prefix 64:ff9b::/96 -> inspect embedded IPv4
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    const embedded: Ipv4Octets = [(g6 >> 8) & 0xff, g6 & 0xff, (g7 >> 8) & 0xff, g7 & 0xff];
    const reason = getBlockedIpv4Reason(embedded);
    if (reason) {
      return `NAT64 embedded ${reason}`;
    }
  }
  // Local-use NAT64 64:ff9b:1::/48
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) {
    return 'IPv6 local-use NAT64 range (64:ff9b:1::/48)';
  }

  // 6to4 prefix 2002::/16 -> inspect embedded IPv4 in groups 1 and 2
  if (g0 === 0x2002) {
    const embedded: Ipv4Octets = [(g1 >> 8) & 0xff, g1 & 0xff, (g2 >> 8) & 0xff, g2 & 0xff];
    const reason = getBlockedIpv4Reason(embedded);
    if (reason) {
      return `6to4 embedded ${reason}`;
    }
  }

  return null;
}

/**
 * Returns true if `rawIp` is a valid IPv4 or IPv6 literal falling in a private,
 * loopback, link-local, CGNAT, multicast, or otherwise reserved range.
 * Non-IP strings return false (callers should validate IP syntax separately).
 */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  const trimmed = rawIp.trim();
  if (!trimmed) {
    return false;
  }

  if (trimmed.startsWith('[') || trimmed.includes(':')) {
    const groups = parseIpv6Groups(trimmed);
    if (!groups) {
      return false;
    }
    return getBlockedIpv6Reason(groups) !== null;
  }

  const ipv4 = parseIpv4Octets(trimmed);
  if (!ipv4) {
    return false;
  }
  return getBlockedIpv4Reason(ipv4) !== null;
}

export function assertSafePublicUrl(rawUrl: string): URL {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new SsrfBlockedError('invalid URL');
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new SsrfBlockedError(`disallowed protocol ${url.protocol}`);
  }

  const rawHost = url.hostname.toLowerCase();
  if (!rawHost) {
    throw new SsrfBlockedError('missing hostname');
  }

  if (rawHost.startsWith('[') || rawHost.includes(':')) {
    const groups = parseIpv6Groups(rawHost);
    if (!groups) {
      throw new SsrfBlockedError(`invalid IPv6 literal ${rawHost}`);
    }
    const reason = getBlockedIpv6Reason(groups);
    if (reason) {
      throw new SsrfBlockedError(reason);
    }
    return url;
  }

  if (rawHost.startsWith('.') || rawHost.includes('..')) {
    throw new SsrfBlockedError(`malformed hostname ${rawHost}`);
  }

  const host = rawHost.endsWith('.') ? rawHost.slice(0, -1) : rawHost;
  if (!host) {
    throw new SsrfBlockedError('empty hostname');
  }

  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localdomain') ||
    host.endsWith('.home.arpa')
  ) {
    throw new SsrfBlockedError(`disallowed internal hostname ${host}`);
  }

  const ipv4 = parseIpv4Octets(host);
  if (ipv4) {
    const reason = getBlockedIpv4Reason(ipv4);
    if (reason) {
      throw new SsrfBlockedError(reason);
    }
    return url;
  }

  if (!host.includes('.')) {
    throw new SsrfBlockedError(`disallowed single-label hostname ${host}`);
  }

  return url;
}

async function readBodyWithByteLimit(
  response: Response,
  method: string,
  maxBytes: number,
  signal: AbortSignal,
  abortPromise: Promise<never>,
): Promise<string> {
  if (signal.aborted) {
    await response.body?.cancel().catch(() => {});
    throw signal.reason ?? new Error('Request timed out');
  }

  if (method === 'HEAD' || !response.body) {
    await response.body?.cancel().catch(() => {});
    return '';
  }

  const contentLengthHeader = response.headers.get('content-length');
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    const declaredBytes = Number(contentLengthHeader.trim());
    if (declaredBytes > maxBytes) {
      await response.body.cancel().catch(() => {});
      throw new Error(
        `Response Content-Length (${declaredBytes}) exceeds maxBytes limit (${maxBytes})`,
      );
    }
  }

  const reader = response.body.getReader();
  const onAbort = () => {
    void reader.cancel().catch(() => {});
  };
  signal.addEventListener('abort', onAbort, { once: true });

  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let finished = false;

  try {
    while (true) {
      if (signal.aborted) {
        throw signal.reason ?? new Error('Request timed out');
      }
      const readPromise = reader.read();
      readPromise.catch(() => {});
      const { done, value } = await Promise.race([readPromise, abortPromise]);
      if (done) {
        finished = true;
        break;
      }
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          throw new Error(`Response body exceeded maxBytes limit (${maxBytes})`);
        }
        chunks.push(value);
      }
    }
  } finally {
    signal.removeEventListener('abort', onAbort);
    if (!finished) {
      await reader.cancel().catch(() => {});
    }
    reader.releaseLock();
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder('utf-8').decode(combined);
}

export async function safeFetchWithRedirects(
  rawUrl: string,
  opts: SafeFetchOptions,
): Promise<SafeFetchResult> {
  if (!Number.isSafeInteger(opts.maxBytes) || opts.maxBytes < 0) {
    throw new RangeError('maxBytes must be a non-negative integer');
  }
  if (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0) {
    throw new RangeError('timeoutMs must be a positive finite number');
  }
  if (!Number.isSafeInteger(opts.maxRedirects) || opts.maxRedirects < 0) {
    throw new RangeError('maxRedirects must be a non-negative integer');
  }

  let currentUrl = assertSafePublicUrl(rawUrl);
  const fetchFn = opts.fetchImpl ?? fetch;

  const controller = new AbortController();
  let rejectAbort: ((reason?: unknown) => void) | undefined;
  const abortPromise = new Promise<never>((_resolve, reject) => {
    rejectAbort = reject;
  });
  // Suppress unhandled rejection if abort fires when no race is active.
  abortPromise.catch(() => {});

  const triggerAbort = (reason: unknown) => {
    if (!controller.signal.aborted) {
      controller.abort(reason);
    }
    rejectAbort?.(reason);
  };

  const externalSignal = opts.init?.signal;
  const onExternalAbort = () => {
    triggerAbort(externalSignal?.reason ?? new Error('Request aborted'));
  };
  if (externalSignal) {
    if (externalSignal.aborted) {
      triggerAbort(externalSignal.reason ?? new Error('Request aborted'));
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  const timeoutId = setTimeout(() => {
    triggerAbort(new Error(`Request timeout after ${opts.timeoutMs}ms`));
  }, opts.timeoutMs);

  const headers = new Headers(opts.init?.headers);
  let currentMethod = (opts.init?.method ?? 'GET').toUpperCase();
  let currentBody = opts.init?.body;

  try {
    for (let redirectCount = 0; ; redirectCount += 1) {
      if (controller.signal.aborted) {
        throw controller.signal.reason ?? new Error('Request aborted');
      }

      const hopInit: RequestInit = {
        ...opts.init,
        method: currentMethod,
        headers: new Headers(headers),
        redirect: 'manual',
        signal: controller.signal,
      };
      if (currentBody !== undefined && currentMethod !== 'GET' && currentMethod !== 'HEAD') {
        hopInit.body = currentBody;
      } else {
        delete hopInit.body;
      }

      const fetchPromise = Promise.resolve().then(() => fetchFn(currentUrl.toString(), hopInit));
      fetchPromise.then(
        (res) => {
          if (controller.signal.aborted) {
            void res.body?.cancel().catch(() => {});
          }
        },
        () => {},
      );
      const response = await Promise.race([fetchPromise, abortPromise]);

      if (REDIRECT_STATUSES.has(response.status)) {
        const location = response.headers.get('location');
        if (location !== null) {
          await response.body?.cancel().catch(() => {});

          if (redirectCount >= opts.maxRedirects) {
            throw new Error(`Exceeded maxRedirects limit (${opts.maxRedirects})`);
          }

          let nextUrl: URL;
          try {
            nextUrl = new URL(location, currentUrl);
          } catch {
            throw new SsrfBlockedError('invalid redirect Location header');
          }
          nextUrl = assertSafePublicUrl(nextUrl.toString());

          if (nextUrl.origin !== currentUrl.origin) {
            for (const sensitiveHeader of CROSS_ORIGIN_STRIP_HEADERS) {
              headers.delete(sensitiveHeader);
            }
          }

          if (
            response.status === 303 ||
            ((response.status === 301 || response.status === 302) && currentMethod === 'POST')
          ) {
            currentMethod = 'GET';
            currentBody = undefined;
            headers.delete('content-length');
            headers.delete('content-type');
          }

          currentUrl = nextUrl;
          continue;
        }
      }

      const bodyText = await readBodyWithByteLimit(
        response,
        currentMethod,
        opts.maxBytes,
        controller.signal,
        abortPromise,
      );
      return { response, bodyText };
    }
  } finally {
    clearTimeout(timeoutId);
    externalSignal?.removeEventListener('abort', onExternalAbort);
  }
}
