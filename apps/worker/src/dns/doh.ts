import {
  inferIpProtocolHint,
  isValidHost,
  isValidIpv4,
  isValidIpv6,
  normalizeHost,
  type DualStackPolicy,
  type IpProtocol,
  type IpProtocolSource,
  type IpVersionOverride,
} from '@nodecheck/shared';
import { assertSafePublicUrl, isPrivateOrReservedIp } from '../security/ssrf';

export const DEFAULT_DOH_ENDPOINTS = [
  'https://cloudflare-dns.com/dns-query',
  'https://dns.alidns.com/resolve',
] as const;

export const DEFAULT_DNS_CACHE_TTL_SEC = 21600;
export const MIN_DNS_CACHE_TTL_SEC = 300;
export const MAX_DNS_CACHE_TTL_SEC = 86400;
export const DEFAULT_DOH_TIMEOUT_MS = 2000;

const MAX_DOH_RESPONSE_BYTES = 64 * 1024;
const DNS_RECORD_TYPE_A = 1;
const DNS_RECORD_TYPE_AAAA = 28;
const DNS_RCODE_NOERROR = 0;
const DNS_RCODE_NXDOMAIN = 3;

export class SubrequestBudget {
  readonly limit: number;
  #used = 0;

  constructor(limit: number) {
    if (!Number.isSafeInteger(limit) || limit < 0) {
      throw new RangeError('SubrequestBudget limit must be a non-negative integer');
    }
    this.limit = limit;
  }

  get used(): number {
    return this.#used;
  }

  remaining(): number {
    return Math.max(0, this.limit - this.#used);
  }

  consume(n: number): boolean {
    if (!Number.isSafeInteger(n) || n < 0) {
      throw new RangeError('SubrequestBudget consume count must be a non-negative integer');
    }
    if (this.#used + n > this.limit) {
      return false;
    }
    this.#used += n;
    return true;
  }
}

export interface DohQueryOptions {
  endpoints?: readonly string[];
  budget: SubrequestBudget;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

export interface DohLookupResult {
  ok: boolean;
  ipv4: string[];
  ipv6: string[];
  minTtlSec: number | null;
  endpoint?: string | null;
  error?: string | null;
  budgetExhausted?: boolean;
  filteredPrivateCount?: number;
}

export interface NodeProtocolResolutionInput {
  host: string;
  name?: string | null;
  tags?: readonly string[];
  ipVersionOverride: IpVersionOverride;
}

export interface NodeProtocolResolution {
  detectedIpProtocol: IpProtocol;
  ipProtocolSource: IpProtocolSource;
  ipv4Addresses: string[];
  ipv6Addresses: string[];
  checkedAt: number;
  ttlExpiresAt: number;
  conflictWarning: string | null;
}

export interface EffectiveIpVersionNodeInput {
  ipVersionOverride: IpVersionOverride;
  detectedIpProtocol: IpProtocol;
  ipProtocolSource: IpProtocolSource;
  name?: string | null;
  host: string;
  tags?: readonly string[];
}

interface ParsedDohAnswers {
  ips: string[];
  minTtlSec: number | null;
  filteredPrivateCount: number;
}

function validateDohEndpointUrl(rawEndpoint: string): URL | null {
  const trimmed = rawEndpoint.trim();
  if (!trimmed) {
    return null;
  }
  try {
    const parsed = assertSafePublicUrl(trimmed);
    if (parsed.protocol !== 'https:') {
      return null;
    }
    if (parsed.username !== '' || parsed.password !== '') {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function formatDnsStatusError(status: number): string {
  if (status === DNS_RCODE_NXDOMAIN) {
    return 'DNS NXDOMAIN (status=3)';
  }
  return `DNS error status=${status}`;
}

async function readBoundedText(
  response: Response,
  maxBytes: number,
  signal: AbortSignal,
  abortPromise: Promise<never>,
): Promise<string> {
  if (signal.aborted) {
    await response.body?.cancel().catch(() => {});
    throw signal.reason ?? new Error('DoH request aborted');
  }

  const contentLengthHeader = response.headers.get('content-length');
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    const declared = Number(contentLengthHeader.trim());
    if (declared > maxBytes) {
      await response.body?.cancel().catch(() => {});
      throw new Error(`DoH response Content-Length (${declared}) exceeds ${maxBytes} bytes`);
    }
  }

  if (!response.body) {
    const textPromise = response.text();
    textPromise.catch(() => {});
    const text = await Promise.race([textPromise, abortPromise]);
    if (new TextEncoder().encode(text).byteLength > maxBytes) {
      throw new Error(`DoH response body exceeds ${maxBytes} bytes`);
    }
    return text;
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
        throw signal.reason ?? new Error('DoH request aborted');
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
          throw new Error(`DoH response body exceeds ${maxBytes} bytes`);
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

function parseDohJsonPayload(bodyText: string, expectedType: 1 | 28): ParsedDohAnswers {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw new Error('DoH response is not valid JSON');
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('DoH response payload is not a JSON object');
  }

  const record = parsed as Record<string, unknown>;
  const status = record.Status;
  if (typeof status !== 'number' || !Number.isInteger(status) || status < 0) {
    throw new Error('DoH response missing valid Status field');
  }
  if (status !== DNS_RCODE_NOERROR) {
    throw new Error(formatDnsStatusError(status));
  }

  const rawAnswer = record.Answer;
  if (rawAnswer !== undefined && rawAnswer !== null && !Array.isArray(rawAnswer)) {
    throw new Error('DoH response Answer field is not an array');
  }

  const answers = Array.isArray(rawAnswer) ? rawAnswer : [];
  const ipSet = new Set<string>();
  let minTtlSec: number | null = null;
  let filteredPrivateCount = 0;

  for (const entry of answers) {
    if (typeof entry !== 'object' || entry === null) {
      continue;
    }
    const answerObj = entry as Record<string, unknown>;
    if (answerObj.type !== expectedType || typeof answerObj.data !== 'string') {
      continue;
    }

    const candidateIp = normalizeHost(answerObj.data);
    const isValidSyntax =
      expectedType === DNS_RECORD_TYPE_A
        ? isValidIpv4(candidateIp)
        : isValidIpv6(candidateIp);
    if (!isValidSyntax) {
      continue;
    }

    if (isPrivateOrReservedIp(candidateIp)) {
      filteredPrivateCount += 1;
      continue;
    }

    ipSet.add(candidateIp);
    const rawTtl = answerObj.TTL;
    if (typeof rawTtl === 'number' && Number.isFinite(rawTtl) && rawTtl >= 0) {
      const normalizedTtl = Math.floor(rawTtl);
      minTtlSec = minTtlSec === null ? normalizedTtl : Math.min(minTtlSec, normalizedTtl);
    }
  }

  return {
    ips: [...ipSet],
    minTtlSec,
    filteredPrivateCount,
  };
}

async function fetchSingleDohRecord(
  endpointUrl: URL,
  host: string,
  recordType: 'A' | 'AAAA',
  fetchFn: typeof fetch,
  signal: AbortSignal,
  abortPromise: Promise<never>,
): Promise<ParsedDohAnswers> {
  const queryUrl = new URL(endpointUrl.toString());
  queryUrl.searchParams.set('name', host);
  queryUrl.searchParams.set('type', recordType);

  const fetchPromise = Promise.resolve().then(() =>
    fetchFn(queryUrl.toString(), {
      method: 'GET',
      headers: { Accept: 'application/dns-json' },
      redirect: 'manual',
      signal,
    }),
  );
  fetchPromise.then(
    (res) => {
      if (signal.aborted) {
        void res.body?.cancel().catch(() => {});
      }
    },
    () => {},
  );

  const response = await Promise.race([fetchPromise, abortPromise]);
  if (!response.ok) {
    await response.body?.cancel().catch(() => {});
    throw new Error(`DoH HTTP ${response.status} for ${recordType}`);
  }

  const bodyText = await readBoundedText(response, MAX_DOH_RESPONSE_BYTES, signal, abortPromise);
  return parseDohJsonPayload(
    bodyText,
    recordType === 'A' ? DNS_RECORD_TYPE_A : DNS_RECORD_TYPE_AAAA,
  );
}

async function querySingleEndpoint(
  endpointUrl: URL,
  host: string,
  timeoutMs: number,
  fetchFn: typeof fetch,
  externalSignal?: AbortSignal,
): Promise<{
  ipv4: string[];
  ipv6: string[];
  minTtlSec: number | null;
  filteredPrivateCount: number;
}> {
  const controller = new AbortController();
  let rejectAbort: ((reason?: unknown) => void) | undefined;
  const abortPromise = new Promise<never>((_resolve, reject) => {
    rejectAbort = reject;
  });
  // Suppress unhandled rejection when abort fires outside active Promise.race.
  abortPromise.catch(() => {});

  const triggerAbort = (reason: unknown) => {
    if (!controller.signal.aborted) {
      controller.abort(reason);
    }
    rejectAbort?.(reason);
  };

  const onExternalAbort = () => {
    triggerAbort(externalSignal?.reason ?? new Error('DoH lookup aborted'));
  };
  if (externalSignal) {
    if (externalSignal.aborted) {
      triggerAbort(externalSignal.reason ?? new Error('DoH lookup aborted'));
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  const timeoutId = setTimeout(() => {
    triggerAbort(new Error(`DoH request timeout after ${timeoutMs}ms`));
  }, timeoutMs);

  try {
    const aPromise = fetchSingleDohRecord(
      endpointUrl,
      host,
      'A',
      fetchFn,
      controller.signal,
      abortPromise,
    );
    const aaaaPromise = fetchSingleDohRecord(
      endpointUrl,
      host,
      'AAAA',
      fetchFn,
      controller.signal,
      abortPromise,
    );

    // Ensure sibling rejections are handled if either query fails first.
    aPromise.catch(() => {});
    aaaaPromise.catch(() => {});

    const [aResult, aaaaResult] = await Promise.all([aPromise, aaaaPromise]);

    let minTtlSec: number | null = null;
    if (aResult.minTtlSec !== null && aaaaResult.minTtlSec !== null) {
      minTtlSec = Math.min(aResult.minTtlSec, aaaaResult.minTtlSec);
    } else {
      minTtlSec = aResult.minTtlSec ?? aaaaResult.minTtlSec;
    }

    return {
      ipv4: aResult.ips,
      ipv6: aaaaResult.ips,
      minTtlSec,
      filteredPrivateCount: aResult.filteredPrivateCount + aaaaResult.filteredPrivateCount,
    };
  } catch (err) {
    triggerAbort(err);
    throw err;
  } finally {
    clearTimeout(timeoutId);
    externalSignal?.removeEventListener('abort', onExternalAbort);
  }
}

export async function queryDohRecords(
  host: string,
  opts: DohQueryOptions,
): Promise<DohLookupResult> {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_DOH_TIMEOUT_MS;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new RangeError('timeoutMs must be a positive finite number');
  }

  const normalizedHost = normalizeHost(host);
  if (!normalizedHost || !isValidHost(normalizedHost)) {
    return {
      ok: false,
      ipv4: [],
      ipv6: [],
      minTtlSec: null,
      endpoint: null,
      error: 'Invalid domain host for DoH lookup',
    };
  }

  if (isValidIpv4(normalizedHost)) {
    const isPrivate = isPrivateOrReservedIp(normalizedHost);
    return {
      ok: true,
      ipv4: isPrivate ? [] : [normalizedHost],
      ipv6: [],
      minTtlSec: null,
      endpoint: null,
      filteredPrivateCount: isPrivate ? 1 : 0,
    };
  }

  if (isValidIpv6(normalizedHost)) {
    const isPrivate = isPrivateOrReservedIp(normalizedHost);
    return {
      ok: true,
      ipv4: [],
      ipv6: isPrivate ? [] : [normalizedHost],
      minTtlSec: null,
      endpoint: null,
      filteredPrivateCount: isPrivate ? 1 : 0,
    };
  }

  const rawEndpoints = opts.endpoints ?? DEFAULT_DOH_ENDPOINTS;
  const validEndpoints: Array<{ raw: string; url: URL }> = [];
  const seenNormalized = new Set<string>();
  for (const raw of rawEndpoints) {
    const parsed = validateDohEndpointUrl(raw);
    if (!parsed) {
      continue;
    }
    const key = parsed.toString();
    if (seenNormalized.has(key)) {
      continue;
    }
    seenNormalized.add(key);
    validEndpoints.push({ raw: raw.trim(), url: parsed });
  }

  if (validEndpoints.length === 0) {
    return {
      ok: false,
      ipv4: [],
      ipv6: [],
      minTtlSec: null,
      endpoint: null,
      error: 'No valid HTTPS DoH endpoints configured',
    };
  }

  const fetchFn = opts.fetchImpl ?? fetch;
  let lastError: string | null = null;

  for (const candidate of validEndpoints) {
    if (opts.signal?.aborted) {
      return {
        ok: false,
        ipv4: [],
        ipv6: [],
        minTtlSec: null,
        endpoint: null,
        error: 'DoH lookup aborted',
      };
    }

    if (!opts.budget.consume(2)) {
      return {
        ok: false,
        ipv4: [],
        ipv6: [],
        minTtlSec: null,
        endpoint: null,
        error: lastError
          ? `${lastError}; fallback skipped: subrequest budget exhausted`
          : 'Subrequest budget exhausted',
        budgetExhausted: true,
      };
    }

    try {
      const result = await querySingleEndpoint(
        candidate.url,
        normalizedHost,
        timeoutMs,
        fetchFn,
        opts.signal,
      );
      return {
        ok: true,
        ipv4: result.ipv4,
        ipv6: result.ipv6,
        minTtlSec: result.minTtlSec,
        endpoint: candidate.raw,
        error: null,
        filteredPrivateCount: result.filteredPrivateCount,
      };
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
      if (opts.signal?.aborted) {
        return {
          ok: false,
          ipv4: [],
          ipv6: [],
          minTtlSec: null,
          endpoint: null,
          error: 'DoH lookup aborted',
        };
      }
    }
  }

  return {
    ok: false,
    ipv4: [],
    ipv6: [],
    minTtlSec: null,
    endpoint: null,
    error: lastError ?? 'DoH lookup failed',
  };
}

export function clampDnsCacheTtlSec(
  minTtlSec: number | null | undefined,
  defaultTtlSec: number = DEFAULT_DNS_CACHE_TTL_SEC,
): number {
  const safeDefault =
    typeof defaultTtlSec === 'number' && Number.isFinite(defaultTtlSec)
      ? Math.min(MAX_DNS_CACHE_TTL_SEC, Math.max(MIN_DNS_CACHE_TTL_SEC, Math.floor(defaultTtlSec)))
      : DEFAULT_DNS_CACHE_TTL_SEC;

  if (typeof minTtlSec === 'number' && Number.isFinite(minTtlSec) && minTtlSec >= 0) {
    return Math.min(MAX_DNS_CACHE_TTL_SEC, Math.max(MIN_DNS_CACHE_TTL_SEC, Math.floor(minTtlSec)));
  }

  return safeDefault;
}

function sanitizePublicIps(rawIps: readonly string[], family: 4 | 6): { ips: string[]; filteredPrivate: number } {
  const ipSet = new Set<string>();
  let filteredPrivate = 0;

  for (const raw of rawIps) {
    if (typeof raw !== 'string') {
      continue;
    }
    const ip = normalizeHost(raw);
    const valid = family === 4 ? isValidIpv4(ip) : isValidIpv6(ip);
    if (!valid) {
      continue;
    }
    if (isPrivateOrReservedIp(ip)) {
      filteredPrivate += 1;
      continue;
    }
    ipSet.add(ip);
  }

  return { ips: [...ipSet], filteredPrivate };
}

function mapOverrideToProtocol(override: Exclude<IpVersionOverride, 'auto'>): IpProtocol {
  if (override === 'ipv4') return 'ipv4';
  if (override === 'ipv6') return 'ipv6';
  return 'dual_stack';
}

export function resolveNodeIpProtocolFromDoh(
  node: NodeProtocolResolutionInput,
  doh: DohLookupResult,
  nowMs: number,
  defaultTtlSec: number = DEFAULT_DNS_CACHE_TTL_SEC,
): NodeProtocolResolution {
  const normalizedHost = normalizeHost(node.host);
  const isLiteralV6 = isValidIpv6(normalizedHost);
  const isLiteralV4 = !isLiteralV6 && isValidIpv4(normalizedHost);
  const isLiteral = isLiteralV4 || isLiteralV6;

  const cleanV4 = sanitizePublicIps(doh.ipv4, 4);
  const cleanV6 = sanitizePublicIps(doh.ipv6, 6);
  const totalFilteredPrivate =
    (doh.filteredPrivateCount ?? 0) + cleanV4.filteredPrivate + cleanV6.filteredPrivate;

  const ipv4Addresses = isLiteralV4
    ? isPrivateOrReservedIp(normalizedHost)
      ? []
      : [normalizedHost]
    : isLiteralV6
      ? []
      : cleanV4.ips;

  const ipv6Addresses = isLiteralV6
    ? isPrivateOrReservedIp(normalizedHost)
      ? []
      : [normalizedHost]
    : isLiteralV4
      ? []
      : cleanV6.ips;

  const hasV4 = ipv4Addresses.length > 0;
  const hasV6 = ipv6Addresses.length > 0;

  const ttlSec = isLiteral
    ? clampDnsCacheTtlSec(doh.minTtlSec, defaultTtlSec)
    : !doh.ok || (!hasV4 && !hasV6 && doh.minTtlSec === null)
      ? MIN_DNS_CACHE_TTL_SEC
      : clampDnsCacheTtlSec(doh.minTtlSec, defaultTtlSec);
  const ttlExpiresAt = nowMs + ttlSec * 1000;

  // Layer 4: Manual override always takes top precedence while preserving DoH IPs/TTL
  if (node.ipVersionOverride !== 'auto') {
    const detectedIpProtocol = mapOverrideToProtocol(node.ipVersionOverride);
    let conflictWarning: string | null = null;

    if (isLiteralV4 && node.ipVersionOverride !== 'ipv4') {
      conflictWarning = '已手动覆盖协议，但节点地址为字面 IPv4';
    } else if (isLiteralV6 && node.ipVersionOverride !== 'ipv6') {
      conflictWarning = '已手动覆盖协议，但节点地址为字面 IPv6';
    } else if (!isLiteral) {
      if (!doh.ok) {
        const detail = doh.error ? `（${doh.error}）` : '';
        conflictWarning = `已手动覆盖协议，但 DoH 解析失败${detail}，暂无法填充解析目标 IP`;
      } else if (node.ipVersionOverride === 'ipv6' && !hasV6 && hasV4) {
        conflictWarning = '已手动覆盖为 IPv6，但 DoH 仅解析到 A 记录（无 AAAA 记录）';
      } else if (node.ipVersionOverride === 'ipv4' && !hasV4 && hasV6) {
        conflictWarning = '已手动覆盖为 IPv4，但 DoH 仅解析到 AAAA 记录（无 A 记录）';
      } else if (node.ipVersionOverride === 'dual' && hasV4 !== hasV6) {
        conflictWarning = '已手动覆盖为双栈，但 DoH 仅解析到单协议族记录';
      } else if (!hasV4 && !hasV6) {
        conflictWarning = '已手动覆盖协议，但 DoH 未解析到有效公网 A/AAAA 记录';
      }
    }

    return {
      detectedIpProtocol,
      ipProtocolSource: 'manual_override',
      ipv4Addresses,
      ipv6Addresses,
      checkedAt: nowMs,
      ttlExpiresAt,
      conflictWarning,
    };
  }

  // Layer 1: Literal IPv6 / IPv4
  if (isLiteralV6) {
    return {
      detectedIpProtocol: 'ipv6',
      ipProtocolSource: 'literal',
      ipv4Addresses,
      ipv6Addresses,
      checkedAt: nowMs,
      ttlExpiresAt,
      conflictWarning: null,
    };
  }
  if (isLiteralV4) {
    return {
      detectedIpProtocol: 'ipv4',
      ipProtocolSource: 'literal',
      ipv4Addresses,
      ipv6Addresses,
      checkedAt: nowMs,
      ttlExpiresAt,
      conflictWarning: null,
    };
  }

  const hint = inferIpProtocolHint({
    host: normalizedHost,
    name: node.name,
    tags: node.tags,
  });

  // Layer 2: Authoritative DoH A / AAAA records
  if (doh.ok && (hasV4 || hasV6)) {
    if (!hasV4 && hasV6) {
      return {
        detectedIpProtocol: 'ipv6',
        ipProtocolSource: 'dns_aaaa_only',
        ipv4Addresses,
        ipv6Addresses,
        checkedAt: nowMs,
        ttlExpiresAt,
        conflictWarning:
          hint.heuristicHint === 'ipv4'
            ? '节点名称/标签/域名包含 IPv4 提示，但 DoH 仅解析到 AAAA 记录（无 A 记录），已锁定按 IPv6 处理，请检查 DNS 解析配置'
            : null,
      };
    }

    if (hasV4 && !hasV6) {
      return {
        detectedIpProtocol: 'ipv4',
        ipProtocolSource: 'dns_a_only',
        ipv4Addresses,
        ipv6Addresses,
        checkedAt: nowMs,
        ttlExpiresAt,
        conflictWarning:
          hint.heuristicHint === 'ipv6'
            ? '节点名称/标签/域名包含 IPv6 提示，但 DoH 仅解析到 A 记录（无 AAAA 记录），已锁定按 IPv4 处理，请检查 DNS 解析配置'
            : null,
      };
    }

    // Both A and AAAA exist: apply Layer 3 dual-stack disambiguation
    const disambiguated: IpProtocol =
      hint.heuristicHint === 'ipv6'
        ? 'ipv6'
        : hint.heuristicHint === 'ipv4'
          ? 'ipv4'
          : 'dual_stack';

    return {
      detectedIpProtocol: disambiguated,
      ipProtocolSource: 'dns_dual_stack',
      ipv4Addresses,
      ipv6Addresses,
      checkedAt: nowMs,
      ttlExpiresAt,
      conflictWarning: null,
    };
  }

  // Layer 3 Fallback: DoH failed, NXDOMAIN, or zero valid public records
  const failurePrefix = !doh.ok
    ? `DoH 解析失败${doh.error ? `（${doh.error}）` : ''}`
    : totalFilteredPrivate > 0
      ? 'DoH 返回记录均为私网/保留地址已被过滤，无有效公网 A/AAAA 记录'
      : 'DoH 未解析到公网 A/AAAA 记录';

  if (hint.heuristicHint === 'ipv6') {
    return {
      detectedIpProtocol: 'ipv6',
      ipProtocolSource: 'heuristic_v6',
      ipv4Addresses: [],
      ipv6Addresses: [],
      checkedAt: nowMs,
      ttlExpiresAt,
      conflictWarning: `${failurePrefix}，已降级使用命名/域名启发式暂按 IPv6 处理`,
    };
  }

  if (hint.heuristicHint === 'ipv4') {
    return {
      detectedIpProtocol: 'ipv4',
      ipProtocolSource: 'heuristic_v4',
      ipv4Addresses: [],
      ipv6Addresses: [],
      checkedAt: nowMs,
      ttlExpiresAt,
      conflictWarning: `${failurePrefix}，已降级使用命名/域名启发式暂按 IPv4 处理`,
    };
  }

  return {
    detectedIpProtocol: 'unknown',
    ipProtocolSource: 'unknown',
    ipv4Addresses: [],
    ipv6Addresses: [],
    checkedAt: nowMs,
    ttlExpiresAt,
    conflictWarning: `${failurePrefix}，且无命名/域名协议提示，节点保持 unknown 暂不发起探测`,
  };
}

export function resolveEffectiveIpVersions(
  node: EffectiveIpVersionNodeInput,
  dualStackPolicy: DualStackPolicy,
): Array<4 | 6> {
  // Layer 4: Manual override always takes top precedence
  if (node.ipVersionOverride === 'ipv4') {
    return [4];
  }
  if (node.ipVersionOverride === 'ipv6') {
    return [6];
  }
  if (node.ipVersionOverride === 'dual') {
    return [4, 6];
  }

  if (node.detectedIpProtocol === 'ipv4') {
    return [4];
  }
  if (node.detectedIpProtocol === 'ipv6') {
    return [6];
  }

  if (node.detectedIpProtocol === 'dual_stack') {
    const hint = inferIpProtocolHint({
      host: node.host,
      name: node.name,
      tags: node.tags,
    });
    if (hint.heuristicHint === 'ipv6') {
      return [6];
    }
    if (hint.heuristicHint === 'ipv4') {
      return [4];
    }
    if (dualStackPolicy === 'prefer_ipv4') {
      return [4];
    }
    if (dualStackPolicy === 'prefer_ipv6') {
      return [6];
    }
    return [4, 6];
  }

  // Strict protection: 'unknown' MUST NEVER silently fall back to IPv4
  return [];
}
