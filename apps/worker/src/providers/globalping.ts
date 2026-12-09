import { type Logger, REDACTED, redactSensitive } from '../security/redact';
import {
  assertSafePublicUrl,
  SsrfBlockedError,
  safeFetchWithRedirects,
} from '../security/ssrf';
import {
  type AdapterContext,
  type NormalizedObservation,
  type ObservationErrorClass,
  type PollCheckResult,
  type ProbeCatalogItem,
  type ProbeGroup,
  type ProbeProviderAdapter,
  type ProbeSelection,
  type ProviderCapabilities,
  ProviderError,
  type ProviderQuotaSnapshot,
  type SubmitCheckRequest,
  type SubmitCheckResult,
} from './types';

export const DEFAULT_GLOBALPING_BASE_URL = 'https://api.globalping.io/v1';

const MAX_ERROR_DETAIL_LEN = 500;
const DEFAULT_PING_PACKETS = 3;
const DEFAULT_POLL_RETRY_AFTER_SEC = 2;
const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;
const MAX_REQUEST_TIMEOUT_MS = 30_000;
const MAX_PROBES_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_DEFAULT_RESPONSE_BYTES = 512 * 1024;

const CN_CT_ASNS = new Set([
  4134, 4809, 4812, 4813, 4816, 4835, 17638, 23650, 23764, 36678, 134419, 134762, 134764, 134774,
  140061, 141998, 148969,
]);

const CN_CU_ASNS = new Set([
  4808, 4837, 9929, 10099, 17621, 17622, 17623, 17633, 17816, 134542, 134543, 135061, 136958,
  136959, 140979,
]);

const CN_CM_ASNS = new Set([
  9394, 9808, 24138, 24400, 24547, 38019, 45057, 56040, 56041, 56042, 56044, 56046, 56047, 56048,
  58453, 134810, 139080, 140292,
]);

const CT_NETWORK_RE = /\b(?:china\s*telecom|chinanet|chinatelecom|ctcc|cn2)\b|电信/i;
const CU_NETWORK_RE = /\b(?:china\s*unicom|china169|cncgroup|cucc|cuii|unicom)\b|联通/i;
const CM_NETWORK_RE = /\b(?:china\s*mobile|cmnet|cmcc|cmi|tietong)\b|移动/i;

const TIMEOUT_TEXT_RE = /\b(?:timed?\s*out|timeout|deadline\s*exceeded)\b/i;
const PROBE_ERR_TEXT_RE =
  /\b(?:probe\s*(?:error|offline|internal|disconnected)|internal\s*error|permission\s*denied|failed\s*to\s*spawn|socket\s*error|ipv6\s+(?:is\s+)?not\s+supported|no\s+ipv6\s+(?:connectivity|probes?))\b/i;
const TARGET_ERROR_RE = /\b(?:target|host|hostname|domain|ip(?:\s+address)?)\b/i;

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

interface GlobalpingLocationSpec {
  continent?: string;
  country?: string;
  city?: string;
  asn?: number;
  network?: string;
  magic?: string;
  limit?: number;
}

interface GlobalpingProbeInfo {
  continent?: string;
  region?: string;
  country?: string;
  state?: string | null;
  city?: string;
  asn?: number;
  network?: string;
  tags?: string[];
}

interface GlobalpingPingStats {
  min?: number | null;
  avg?: number | null;
  max?: number | null;
  loss?: number | null;
  total?: number | null;
  rcv?: number | null;
  drop?: number | null;
}

interface GlobalpingDnsAnswer {
  name?: string;
  type?: string;
  ttl?: number;
  class?: string;
  value?: string;
}

interface GlobalpingMeasurementResult {
  status?: string;
  rawOutput?: string;
  resolvedAddress?: string | null;
  resolvedHostname?: string | null;
  stats?: GlobalpingPingStats;
  statusCode?: number;
  statusCodeName?: string;
  answers?: GlobalpingDnsAnswer[];
  hops?: Array<{ answers?: GlobalpingDnsAnswer[] }>;
  timings?: { total?: number | null };
}

interface GlobalpingMeasurementResponse {
  id?: string;
  type?: string;
  status?: string;
  results?: Array<{
    probe?: GlobalpingProbeInfo;
    result?: GlobalpingMeasurementResult;
  }>;
}

interface GlobalpingProbeListItem {
  id?: string;
  version?: string;
  location?: GlobalpingProbeInfo;
  tags?: string[];
  resolvers?: string[];
}

interface GlobalpingLimitsResponse {
  rateLimit?: {
    measurements?: {
      create?: {
        type?: string;
        limit?: number;
        remaining?: number;
        reset?: number;
      };
    };
  };
  credits?: {
    remaining?: number;
  };
}

interface GlobalpingErrorBody {
  error?: {
    type?: string;
    message?: string;
    params?: Record<string, unknown>;
  };
  message?: string;
}

export interface GlobalpingAdapterOptions {
  token?: string | null;
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  logger?: Logger;
}

const OVERSEAS_LOCATIONS: ReadonlyArray<Omit<GlobalpingLocationSpec, 'limit'>> = [
  { continent: 'NA' },
  { continent: 'EU' },
  { country: 'JP' },
  { country: 'SG' },
];

export function classifyGlobalpingProbeGroup(probe: {
  country?: string | null;
  asn?: number | null;
  network?: string | null;
}): ProbeGroup {
  const country = probe.country?.trim().toUpperCase() ?? '';
  if (country.length > 0 && country !== 'CN') {
    return 'overseas';
  }

  const asn = typeof probe.asn === 'number' && Number.isFinite(probe.asn) ? probe.asn : null;
  if (asn !== null) {
    if (CN_CT_ASNS.has(asn)) {
      return 'cn_ct';
    }
    if (CN_CU_ASNS.has(asn)) {
      return 'cn_cu';
    }
    if (CN_CM_ASNS.has(asn)) {
      return 'cn_cm';
    }
  }

  const network = probe.network?.trim() ?? '';
  if (network.length > 0) {
    if (CT_NETWORK_RE.test(network)) {
      return 'cn_ct';
    }
    if (CU_NETWORK_RE.test(network)) {
      return 'cn_cu';
    }
    if (CM_NETWORK_RE.test(network)) {
      return 'cn_cm';
    }
  }

  return 'other';
}

function slugSegment(input: string): string {
  const cleaned = input
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return cleaned.length > 0 ? cleaned : 'unknown';
}

function buildProbeCode(probe: GlobalpingProbeInfo | undefined, fallbackIndex: number): string {
  const country = probe?.country?.trim().toLowerCase();
  const asn = typeof probe?.asn === 'number' && Number.isFinite(probe.asn) ? probe.asn : null;
  const city = probe?.city?.trim();
  if (!country && asn === null && !city) {
    return `gp:probe-${fallbackIndex}`;
  }
  return `gp:${country || 'xx'}:${asn ?? 0}:${slugSegment(city || 'any')}`;
}

function buildProbeLabel(probe: GlobalpingProbeInfo | undefined, fallbackCode: string): string {
  if (!probe) {
    return fallbackCode;
  }
  const parts = [probe.city?.trim(), probe.country?.trim().toUpperCase(), probe.network?.trim()].filter(
    (part): part is string => Boolean(part && part.length > 0),
  );
  return parts.length > 0 ? parts.join(' · ') : fallbackCode;
}

function detectIpVersion(ip: string | null | undefined): 4 | 6 | null {
  if (!ip) {
    return null;
  }
  const trimmed = ip.trim();
  if (trimmed.includes(':')) {
    return 6;
  }
  if (IPV4_RE.test(trimmed)) {
    return 4;
  }
  return null;
}

function parseNonNegativeIntHeader(headers: Headers, name: string): number | undefined {
  const raw = headers.get(name)?.trim();
  if (!raw || !/^\d+$/.test(raw)) {
    return undefined;
  }
  const parsed = Number.parseInt(raw, 10);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
}

function parseRetryAfterSec(headers: Headers, nowMs: number): number | undefined {
  const retryAfter = headers.get('Retry-After')?.trim();
  if (retryAfter) {
    if (/^\d+$/.test(retryAfter)) {
      return Number.parseInt(retryAfter, 10);
    }
    const parsedDate = Date.parse(retryAfter);
    if (Number.isFinite(parsedDate)) {
      return Math.max(0, Math.ceil((parsedDate - nowMs) / 1000));
    }
  }

  const rateLimitReset = parseNonNegativeIntHeader(headers, 'X-RateLimit-Reset');
  if (rateLimitReset !== undefined) {
    // Globalping sends delta seconds, but handle epoch seconds defensively.
    if (rateLimitReset > 1_000_000_000) {
      return Math.max(0, rateLimitReset - Math.floor(nowMs / 1000));
    }
    return rateLimitReset;
  }

  return undefined;
}

function isAbortOrTimeoutError(err: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted) {
    return true;
  }
  if (typeof err === 'object' && err !== null && 'name' in err) {
    const name = (err as { name?: unknown }).name;
    return name === 'AbortError' || name === 'TimeoutError';
  }
  return false;
}

function buildLocations(selection: ProbeSelection): {
  locations: GlobalpingLocationSpec[];
  requestedProbes: number;
} {
  const locations: GlobalpingLocationSpec[] = [];
  let requestedProbes = 0;

  if (selection.probeCodes && selection.probeCodes.length > 0) {
    for (const rawCode of selection.probeCodes) {
      const code = rawCode.trim();
      if (!code) {
        continue;
      }
      const match = /^gp:([a-z]{2}):(\d+):([^:]+)/i.exec(code);
      if (match) {
        const country = match[1]!.toUpperCase();
        const asn = Number.parseInt(match[2]!, 10);
        const loc: GlobalpingLocationSpec = { limit: 1 };
        if (country !== 'XX') {
          loc.country = country;
        }
        if (asn > 0) {
          loc.asn = asn;
        }
        if (!loc.country && !loc.asn) {
          loc.magic = 'world';
        }
        locations.push(loc);
      } else {
        locations.push({ magic: code, limit: 1 });
      }
      requestedProbes += 1;
    }
    if (locations.length > 0) {
      return { locations, requestedProbes };
    }
  }

  const limitPerGroup = Math.min(20, Math.max(1, Math.trunc(selection.limitPerGroup ?? 1)));
  const uniqueGroups = Array.from(new Set(selection.groups ?? []));

  for (const group of uniqueGroups) {
    switch (group) {
      case 'cn_ct':
        locations.push({ magic: 'CN+China Telecom', limit: limitPerGroup });
        requestedProbes += limitPerGroup;
        break;
      case 'cn_cu':
        locations.push({ magic: 'CN+China Unicom', limit: limitPerGroup });
        requestedProbes += limitPerGroup;
        break;
      case 'cn_cm':
        locations.push({ magic: 'CN+China Mobile', limit: limitPerGroup });
        requestedProbes += limitPerGroup;
        break;
      case 'overseas': {
        const bucketCount = Math.min(limitPerGroup, OVERSEAS_LOCATIONS.length);
        const base = Math.floor(limitPerGroup / bucketCount);
        const remainder = limitPerGroup % bucketCount;
        for (let i = 0; i < bucketCount; i += 1) {
          const count = base + (i < remainder ? 1 : 0);
          if (count > 0) {
            locations.push({ ...OVERSEAS_LOCATIONS[i]!, limit: count });
            requestedProbes += count;
          }
        }
        break;
      }
      case 'other':
        locations.push({ magic: 'world', limit: limitPerGroup });
        requestedProbes += limitPerGroup;
        break;
    }
  }

  if (locations.length === 0) {
    locations.push({ continent: 'NA', limit: 1 });
    requestedProbes = 1;
  }

  return { locations, requestedProbes };
}

function sanitizeDetail(raw: string | undefined | null, secretToken: string | null): string | null {
  if (!raw) {
    return null;
  }
  let text = String(redactSensitive(raw));
  if (secretToken && text.includes(secretToken)) {
    text = text.replaceAll(secretToken, REDACTED);
  }
  const trimmed = text.trim();
  if (!trimmed) {
    return null;
  }
  return trimmed.length > MAX_ERROR_DETAIL_LEN
    ? `${trimmed.slice(0, MAX_ERROR_DETAIL_LEN)}...`
    : trimmed;
}

function stripLiteralSecret(value: unknown, secret: string, depth = 0): unknown {
  if (depth >= 12 || value === null || value === undefined) {
    return value;
  }
  if (typeof value === 'string') {
    return value.includes(secret) ? value.replaceAll(secret, REDACTED) : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => stripLiteralSecret(item, secret, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = stripLiteralSecret(v, secret, depth + 1);
    }
    return out;
  }
  return value;
}

function extractDnsIp(result: GlobalpingMeasurementResult): string | null {
  const answers =
    result.answers ??
    (result.hops && result.hops.length > 0
      ? result.hops[result.hops.length - 1]?.answers
      : undefined) ??
    [];

  for (const ans of answers) {
    const recType = ans.type?.toUpperCase();
    const val = ans.value?.trim();
    if (val && (recType === 'A' || recType === 'AAAA')) {
      return val;
    }
  }

  if (result.resolvedAddress?.trim()) {
    return result.resolvedAddress.trim();
  }
  return null;
}

function classifyFailureDetail(rawOutput: string | undefined): ObservationErrorClass {
  if (rawOutput) {
    if (TIMEOUT_TEXT_RE.test(rawOutput)) {
      return 'timeout';
    }
    if (PROBE_ERR_TEXT_RE.test(rawOutput)) {
      return 'probe_error';
    }
  }
  return 'target_unreachable';
}

function clampLossPct(loss: number): number {
  if (!Number.isFinite(loss)) {
    return 100;
  }
  return Math.min(100, Math.max(0, loss));
}

function finiteOrNull(val: number | null | undefined): number | null {
  return typeof val === 'number' && Number.isFinite(val) ? val : null;
}

function nonNegativeFiniteOrNull(val: number | null | undefined): number | null {
  return typeof val === 'number' && Number.isFinite(val) && val >= 0 ? val : null;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function classifyValidationError(
  errType: string | undefined,
  errMessage: string,
  params: Record<string, unknown> | undefined,
): 'TARGET_UNREACHABLE' | 'PROBE_UNAVAILABLE' {
  if (
    errType === 'no_probes_found' ||
    errType === 'probes_unavailable' ||
    /\b(?:no\s+.*probes?|probes?\s+(?:unavailable|offline|not\s+found)|not\s+enough\s+probes?|no\s+matching\s+(?:probes?|locations?))\b/i.test(
      errMessage,
    ) ||
    /\b(?:ipv6|ip\s*version\s*6)\b.*\b(?:not\s+supported|unsupported|unavailable|not\s+available)\b/i.test(
      errMessage,
    ) ||
    /\b(?:not\s+supported|unsupported|unavailable|not\s+available)\b.*\b(?:ipv6|ip\s*version\s*6)\b/i.test(
      errMessage,
    )
  ) {
    return 'PROBE_UNAVAILABLE';
  }
  if (isPlainObject(params)) {
    const keys = Object.keys(params);
    if (keys.length > 0) {
      return Object.prototype.hasOwnProperty.call(params, 'target')
        ? 'TARGET_UNREACHABLE'
        : 'PROBE_UNAVAILABLE';
    }
  }
  return TARGET_ERROR_RE.test(errMessage) ? 'TARGET_UNREACHABLE' : 'PROBE_UNAVAILABLE';
}

export class GlobalpingAdapter implements ProbeProviderAdapter {
  readonly type = 'globalping' as const;

  readonly #token: string | null;
  readonly #baseUrl: string;
  readonly #fetchImpl: typeof fetch;
  readonly #logger?: Logger;

  constructor(options: GlobalpingAdapterOptions = {}) {
    const trimmedToken = options.token?.trim() ?? '';
    this.#token = trimmedToken.length > 0 ? trimmedToken : null;
    this.#baseUrl = (options.baseUrl ?? DEFAULT_GLOBALPING_BASE_URL).replace(/\/+$/, '');
    this.#fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.#logger = options.logger;
  }

  getCapabilities(): ProviderCapabilities {
    return {
      supportsTcpPing: true,
      supportsIcmpPing: true,
      supportsDns: true,
      supportsCustomSniTls: false,
      supportsIpv6: true,
      returnsConnectedIp: true,
      supportsIdempotencyKey: false,
      billingModel: 'free_rate_limited',
      resultTtlSec: null,
      recommendedMinPollSec: DEFAULT_POLL_RETRY_AFTER_SEC,
    };
  }

  async listProbes(ctx: AdapterContext): Promise<ProbeCatalogItem[]> {
    const { status, data: raw } = await this.#requestJson<unknown>('GET', '/probes', {
      ctx,
      isSubmit: false,
      maxBytes: MAX_PROBES_RESPONSE_BYTES,
    });
    if (!Array.isArray(raw)) {
      throw new ProviderError('PROVIDER_OUTAGE', 'Globalping /probes returned non-array payload', {
        httpStatus: status,
        providerType: this.type,
      });
    }

    const seenCodes = new Map<string, number>();
    const catalog: ProbeCatalogItem[] = [];

    for (let i = 0; i < raw.length; i += 1) {
      const item = raw[i] as GlobalpingProbeListItem | null | undefined;
      if (!item || typeof item !== 'object') {
        continue;
      }
      const loc = item.location;
      const baseCode = item.id?.trim() || buildProbeCode(loc, i + 1);
      const count = (seenCodes.get(baseCode) ?? 0) + 1;
      seenCodes.set(baseCode, count);
      const probeCode = count === 1 ? baseCode : `${baseCode}:${count}`;

      const tags = Array.isArray(item.tags) ? item.tags : [];
      const resolvers = Array.isArray(item.resolvers) ? item.resolvers : [];
      const supportsIpv6 =
        tags.some((tag) => typeof tag === 'string' && /ipv6/i.test(tag)) ||
        resolvers.some((resolver) => typeof resolver === 'string' && resolver.includes(':'));

      catalog.push({
        probeCode,
        displayName: buildProbeLabel(loc, probeCode),
        country: loc?.country?.trim().toUpperCase() || null,
        region: loc?.state?.trim() || loc?.region?.trim() || null,
        city: loc?.city?.trim() || null,
        isp: loc?.network?.trim() || null,
        asn: typeof loc?.asn === 'number' && Number.isFinite(loc.asn) ? loc.asn : null,
        probeGroup: classifyGlobalpingProbeGroup({
          country: loc?.country,
          asn: loc?.asn,
          network: loc?.network,
        }),
        supportsIpv6,
        online: true,
      });
    }

    return catalog;
  }

  async getQuota(ctx: AdapterContext): Promise<ProviderQuotaSnapshot | null> {
    const { status, data: raw } = await this.#requestJson<unknown>('GET', '/limits', {
      ctx,
      isSubmit: false,
    });
    if (!isPlainObject(raw) || !isPlainObject(raw.rateLimit)) {
      throw new ProviderError('PROVIDER_OUTAGE', 'Globalping /limits returned invalid payload', {
        httpStatus: status,
        providerType: this.type,
      });
    }

    const data = raw as GlobalpingLimitsResponse;
    const createLimit = data.rateLimit?.measurements?.create;

    return {
      billingModel: 'free_rate_limited',
      remainingCredits: finiteOrNull(data.credits?.remaining),
      totalCredits: null,
      rateLimitLimit: finiteOrNull(createLimit?.limit),
      rateLimitRemaining: finiteOrNull(createLimit?.remaining),
      rateLimitResetSec: finiteOrNull(createLimit?.reset),
      authenticated: createLimit?.type === 'user' || this.#token !== null,
      raw,
      syncedAt: ctx.nowMs ?? Date.now(),
    };
  }

  async submitCheck(ctx: AdapterContext, req: SubmitCheckRequest): Promise<SubmitCheckResult> {
    const targetHost = req.targetHost.trim();
    if (!targetHost) {
      throw new ProviderError('TARGET_UNREACHABLE', 'Globalping targetHost must not be empty', {
        providerType: this.type,
      });
    }

    if (req.checkType === 'tls_sni') {
      throw new ProviderError(
        'PROBE_UNAVAILABLE',
        'Globalping adapter does not support tls_sni checks',
        { providerType: this.type },
      );
    }

    if (
      req.checkType === 'tcping' &&
      (req.targetPort === undefined ||
        !Number.isInteger(req.targetPort) ||
        req.targetPort < 1 ||
        req.targetPort > 65535)
    ) {
      throw new ProviderError(
        'PROBE_UNAVAILABLE',
        'Globalping tcping requires a valid integer targetPort (1-65535)',
        { providerType: this.type },
      );
    }

    const { locations, requestedProbes } = buildLocations(req.probeSelection);
    const resolvedIpVersion =
      req.ipVersion === 4 || req.ipVersion === 6 ? req.ipVersion : req.probeSelection.ipVersion;
    const explicitIpVersion =
      resolvedIpVersion === 4 || resolvedIpVersion === 6 ? resolvedIpVersion : undefined;

    let payload: Record<string, unknown>;
    if (req.checkType === 'tcping') {
      payload = {
        type: 'ping',
        target: targetHost,
        locations,
        measurementOptions: {
          protocol: 'TCP',
          port: req.targetPort,
          packets: DEFAULT_PING_PACKETS,
          ...(explicitIpVersion !== undefined ? { ipVersion: explicitIpVersion } : {}),
        },
      };
    } else if (req.checkType === 'icmp_ping') {
      payload = {
        type: 'ping',
        target: targetHost,
        locations,
        measurementOptions: {
          protocol: 'ICMP',
          packets: DEFAULT_PING_PACKETS,
          ...(explicitIpVersion !== undefined ? { ipVersion: explicitIpVersion } : {}),
        },
      };
    } else {
      // Globalping DNS selects record family via query.type (A vs AAAA); omit ipVersion
      // so IPv4-only probes can still resolve AAAA records without forcing IPv6 transport.
      payload = {
        type: 'dns',
        target: targetHost,
        locations,
        measurementOptions: {
          query: {
            type: explicitIpVersion === 6 ? 'AAAA' : 'A',
          },
        },
      };
    }

    const { status, headers, data: raw } = await this.#requestJson<unknown>(
      'POST',
      '/measurements',
      {
        ctx,
        body: JSON.stringify(payload),
        timeoutMs: req.timeoutMs,
        isSubmit: true,
      },
    );

    if (!isPlainObject(raw) || typeof raw.id !== 'string' || raw.id.length === 0) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        'Globalping /measurements response missing measurement id',
        { httpStatus: status, providerType: this.type },
      );
    }

    const rateLimitRemaining = parseNonNegativeIntHeader(headers, 'X-RateLimit-Remaining');
    const estimatedCredits =
      typeof raw.probesCount === 'number' && Number.isFinite(raw.probesCount)
        ? raw.probesCount
        : requestedProbes;

    return {
      mode: 'async',
      externalTaskId: raw.id,
      estimatedCredits,
      ...(rateLimitRemaining !== undefined ? { rateLimitRemaining } : {}),
    };
  }

  async pollResult(ctx: AdapterContext, externalTaskId: string): Promise<PollCheckResult> {
    const encodedId = encodeURIComponent(externalTaskId);
    const { status, data: raw } = await this.#requestJson<unknown>(
      'GET',
      `/measurements/${encodedId}`,
      {
        ctx,
        isSubmit: false,
        allowNotFound: true,
      },
    );

    if (status === 404) {
      return {
        status: 'expired',
        observations: [],
      };
    }

    if (!isPlainObject(raw) || typeof raw.status !== 'string') {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `Globalping /measurements/${encodedId} returned invalid payload`,
        { httpStatus: status, providerType: this.type },
      );
    }

    const data = raw as GlobalpingMeasurementResponse;
    const observedAt = ctx.nowMs ?? Date.now();
    const results = Array.isArray(data.results) ? data.results : [];
    const measurementType = data.type ?? 'ping';
    const observations: NormalizedObservation[] = [];
    const seenCodes = new Map<string, number>();
    let hasPendingProbe = false;

    for (let i = 0; i < results.length; i += 1) {
      const entry = results[i];
      if (!entry) {
        continue;
      }
      const probeStatus = entry.result?.status;
      if (probeStatus === 'in-progress' || probeStatus === 'in_progress') {
        hasPendingProbe = true;
        continue;
      }
      const baseCode = buildProbeCode(entry.probe, i + 1);
      const count = (seenCodes.get(baseCode) ?? 0) + 1;
      seenCodes.set(baseCode, count);
      const probeCode = count === 1 ? baseCode : `${baseCode}:${count}`;
      observations.push(
        this.#normalizeProbeObservation(
          entry.probe,
          entry.result,
          measurementType,
          probeCode,
          observedAt,
        ),
      );
    }

    const overallStatus = data.status;
    if (overallStatus === 'in-progress' || overallStatus === 'in_progress') {
      return {
        status: 'in_progress',
        observations,
        retryAfterSec: DEFAULT_POLL_RETRY_AFTER_SEC,
      };
    }
    if (overallStatus === 'finished') {
      return {
        status: hasPendingProbe ? 'partial' : 'completed',
        observations,
        actualCredits: results.length,
      };
    }
    return {
      status: 'failed',
      observations,
    };
  }

  #normalizeProbeObservation(
    probe: GlobalpingProbeInfo | undefined,
    result: GlobalpingMeasurementResult | undefined,
    measurementType: string,
    probeCode: string,
    observedAt: number,
  ): NormalizedObservation {
    const probeGroup = classifyGlobalpingProbeGroup({
      country: probe?.country,
      asn: probe?.asn,
      network: probe?.network,
    });
    const probeLabel = buildProbeLabel(probe, probeCode);

    if (!result || result.status === 'offline') {
      return {
        probeCode,
        probeGroup,
        probeLabel,
        ipVersion: null,
        resolvedIp: null,
        connectedIpKnown: false,
        success: false,
        lossPct: 100,
        rttMinMs: null,
        rttAvgMs: null,
        rttMaxMs: null,
        errorClass: 'probe_error',
        errorDetail: sanitizeDetail(result?.rawOutput ?? 'Globalping probe offline', this.#token),
        observedAt,
      };
    }

    if (result.status === 'failed') {
      const resolvedIp = result.resolvedAddress?.trim() || null;
      return {
        probeCode,
        probeGroup,
        probeLabel,
        ipVersion: detectIpVersion(resolvedIp),
        resolvedIp,
        connectedIpKnown: Boolean(resolvedIp),
        success: false,
        lossPct: 100,
        rttMinMs: null,
        rttAvgMs: null,
        rttMaxMs: null,
        errorClass: classifyFailureDetail(result.rawOutput),
        errorDetail: sanitizeDetail(result.rawOutput ?? 'Globalping measurement failed', this.#token),
        observedAt,
      };
    }

    const isDns =
      measurementType === 'dns' ||
      Array.isArray(result.answers) ||
      typeof result.statusCodeName === 'string';

    if (isDns) {
      const resolvedIp = extractDnsIp(result);
      const answers =
        result.answers ??
        (result.hops && result.hops.length > 0
          ? result.hops[result.hops.length - 1]?.answers
          : undefined) ??
        [];
      const statusCodeName = result.statusCodeName?.toUpperCase();
      const statusOk =
        statusCodeName !== undefined
          ? statusCodeName === 'NOERROR'
          : result.statusCode !== undefined
            ? result.statusCode === 0
            : true;
      const success = statusOk && (answers.length > 0 || resolvedIp !== null);
      const totalMs = nonNegativeFiniteOrNull(result.timings?.total);

      let errorClass: ObservationErrorClass = 'none';
      let errorDetail: string | null = null;
      if (!success) {
        errorClass = classifyFailureDetail(result.rawOutput);
        errorDetail = sanitizeDetail(
          result.rawOutput ??
            (statusCodeName && statusCodeName !== 'NOERROR'
              ? `DNS ${statusCodeName}`
              : 'DNS query returned no answers'),
          this.#token,
        );
      }

      return {
        probeCode,
        probeGroup,
        probeLabel,
        ipVersion: detectIpVersion(resolvedIp),
        resolvedIp,
        connectedIpKnown: Boolean(resolvedIp),
        success,
        lossPct: success ? 0 : 100,
        rttMinMs: null,
        rttAvgMs: totalMs,
        rttMaxMs: null,
        errorClass,
        errorDetail,
        observedAt,
      };
    }

    // Ping (TCP or ICMP)
    const stats = result.stats;
    const resolvedIp = result.resolvedAddress?.trim() || null;
    const rttMinMs = nonNegativeFiniteOrNull(stats?.min);
    const rttAvgMs = nonNegativeFiniteOrNull(stats?.avg);
    const rttMaxMs = nonNegativeFiniteOrNull(stats?.max);
    const lossPct = typeof stats?.loss === 'number' ? clampLossPct(stats.loss) : null;

    let success: boolean;
    if (typeof stats?.rcv === 'number') {
      success = stats.rcv > 0;
    } else if (lossPct !== null) {
      success = lossPct < 100;
    } else {
      success = rttAvgMs !== null;
    }

    const errorClass: ObservationErrorClass = success
      ? 'none'
      : classifyFailureDetail(result.rawOutput);
    const errorDetail = success
      ? null
      : sanitizeDetail(result.rawOutput ?? '100% packet loss', this.#token);

    return {
      probeCode,
      probeGroup,
      probeLabel,
      ipVersion: detectIpVersion(resolvedIp),
      resolvedIp,
      connectedIpKnown: Boolean(resolvedIp),
      success,
      lossPct: lossPct ?? (success ? 0 : 100),
      rttMinMs,
      rttAvgMs,
      rttMaxMs,
      errorClass,
      errorDetail,
      observedAt,
    };
  }

  async #requestJson<T>(
    method: 'GET' | 'POST',
    path: string,
    opts: {
      ctx: AdapterContext;
      body?: string;
      timeoutMs?: number;
      maxBytes?: number;
      isSubmit: boolean;
      allowNotFound?: boolean;
    },
  ): Promise<{ status: number; headers: Headers; data: T | null }> {
    let validatedUrl: URL;
    try {
      const parsedBase = assertSafePublicUrl(this.#baseUrl);
      if (parsedBase.username || parsedBase.password) {
        throw new SsrfBlockedError('baseUrl must not contain embedded credentials');
      }
      if (parsedBase.search || parsedBase.hash) {
        throw new SsrfBlockedError('baseUrl must not contain query string or fragment');
      }
      validatedUrl = assertSafePublicUrl(`${this.#baseUrl}${path}`);
    } catch (err) {
      const detail = this.#redactToken(err instanceof Error ? err.message : String(err));
      throw new ProviderError('PROVIDER_OUTAGE', `Blocked unsafe Globalping URL: ${detail}`, {
        providerType: this.type,
        cause: this.#sanitizeCause(err),
      });
    }

    const headers = new Headers({
      Accept: 'application/json',
      'User-Agent': 'NodeCheck/1.0',
    });
    if (opts.body !== undefined) {
      headers.set('Content-Type', 'application/json');
    }
    if (this.#token !== null) {
      try {
        headers.set('Authorization', `Bearer ${this.#token}`);
      } catch (err) {
        const detail = this.#redactToken(err instanceof Error ? err.message : String(err));
        throw new ProviderError(
          'PROVIDER_OUTAGE',
          `Globalping ${method} ${path} invalid Authorization header: ${detail}`,
          {
            providerType: this.type,
            cause: this.#sanitizeCause(err),
          },
        );
      }
    }

    const logger = opts.ctx.logger ?? this.#logger;
    const nowMs = opts.ctx.nowMs ?? Date.now();
    const timeoutMs =
      typeof opts.timeoutMs === 'number' && Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0
        ? Math.min(MAX_REQUEST_TIMEOUT_MS, Math.max(10, Math.trunc(opts.timeoutMs)))
        : DEFAULT_REQUEST_TIMEOUT_MS;
    const maxBytes = opts.maxBytes ?? MAX_DEFAULT_RESPONSE_BYTES;

    let res: Response;
    let rawBody: string;
    let receivedHttpStatus: number | undefined;
    try {
      const fetched = await safeFetchWithRedirects(validatedUrl.toString(), {
        maxBytes,
        timeoutMs,
        maxRedirects: 0,
        fetchImpl: async (input, init) => {
          const response = await this.#fetchImpl(input, init);
          receivedHttpStatus = response.status;
          return response;
        },
        init: {
          method,
          headers,
          body: opts.body,
          signal: opts.ctx.signal,
        },
      });
      res = fetched.response;
      rawBody = fetched.bodyText;
    } catch (err) {
      const detail = this.#redactToken(err instanceof Error ? err.message : String(err));
      const isBlockedOrRedirectOrSize =
        err instanceof SsrfBlockedError ||
        /Exceeded maxRedirects|exceeds maxBytes|exceeded maxBytes/i.test(detail);
      const aborted =
        !isBlockedOrRedirectOrSize &&
        (isAbortOrTimeoutError(err, opts.ctx.signal) ||
          /Request timeout after|Request aborted|timed?\s*out/i.test(detail));
      const code = aborted && opts.isSubmit ? 'SUBMIT_TIMEOUT_UNCERTAIN' : 'PROVIDER_OUTAGE';
      logger?.warn('globalping_request_failed', {
        method,
        path,
        ...(receivedHttpStatus !== undefined ? { httpStatus: receivedHttpStatus } : {}),
        code,
        detail,
      });
      throw new ProviderError(code, `Globalping ${method} ${path} failed: ${detail}`, {
        ...(receivedHttpStatus !== undefined ? { httpStatus: receivedHttpStatus } : {}),
        providerType: this.type,
        cause: this.#sanitizeCause(err),
      });
    }

    if (opts.allowNotFound && res.status === 404) {
      return { status: 404, headers: res.headers, data: null };
    }

    if (res.ok) {
      try {
        const data = JSON.parse(rawBody) as T;
        return { status: res.status, headers: res.headers, data };
      } catch (err) {
        throw new ProviderError('PROVIDER_OUTAGE', `Globalping ${path} returned invalid JSON`, {
          httpStatus: res.status,
          providerType: this.type,
          cause: this.#sanitizeCause(err),
        });
      }
    }

    const safeBody = this.#redactToken(rawBody);
    const parsedErr = this.#tryParseErrorBody(rawBody);
    const errType = parsedErr?.error?.type?.toLowerCase();
    const errParams = isPlainObject(parsedErr?.error?.params)
      ? parsedErr.error.params
      : undefined;
    const baseErrMessage = this.#redactToken(
      parsedErr?.error?.message ?? parsedErr?.message ?? safeBody.slice(0, 200),
    );
    const paramsSummary = errParams ? this.#formatErrorParams(errParams) : '';
    const errMessage = paramsSummary ? `${baseErrMessage} (${paramsSummary})` : baseErrMessage;

    if (res.status === 429) {
      const retryAfterSec = parseRetryAfterSec(res.headers, nowMs);
      logger?.warn('globalping_rate_limited', {
        method,
        path,
        httpStatus: 429,
        retryAfterSec,
      });
      throw new ProviderError(
        'PROVIDER_RATE_LIMITED',
        `Globalping rate limited (429): ${errMessage || 'Too Many Requests'}`,
        {
          httpStatus: 429,
          retryAfterSec,
          providerType: this.type,
        },
      );
    }

    if (res.status === 422) {
      const code = classifyValidationError(errType, baseErrMessage, errParams);
      throw new ProviderError(code, `Globalping rejected request (422): ${errMessage}`, {
        httpStatus: 422,
        providerType: this.type,
      });
    }

    if (res.status === 400) {
      const code = classifyValidationError(errType, baseErrMessage, errParams);
      throw new ProviderError(code, `Globalping bad request (400): ${errMessage}`, {
        httpStatus: 400,
        providerType: this.type,
      });
    }

    if (res.status >= 500 || res.status === 401 || res.status === 403) {
      logger?.warn('globalping_upstream_error', {
        method,
        path,
        httpStatus: res.status,
      });
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `Globalping upstream error (${res.status}): ${errMessage || res.statusText}`,
        {
          httpStatus: res.status,
          providerType: this.type,
        },
      );
    }

    throw new ProviderError(
      'PROVIDER_OUTAGE',
      `Globalping unexpected HTTP ${res.status}: ${errMessage || res.statusText}`,
      {
        httpStatus: res.status,
        providerType: this.type,
      },
    );
  }

  #tryParseErrorBody(rawBody: string): GlobalpingErrorBody | null {
    if (!rawBody || !rawBody.trim().startsWith('{')) {
      return null;
    }
    try {
      const parsed: unknown = JSON.parse(rawBody);
      return isPlainObject(parsed) ? (parsed as GlobalpingErrorBody) : null;
    } catch {
      return null;
    }
  }

  #formatErrorParams(params: Record<string, unknown>): string {
    const entries = Object.entries(params)
      .slice(0, 5)
      .map(([k, v]) => `${k}: ${this.#redactToken(typeof v === 'string' ? v : JSON.stringify(v))}`);
    return entries.join('; ').slice(0, 240);
  }

  #redactToken(input: string): string {
    const redacted = String(redactSensitive(input));
    if (this.#token && redacted.includes(this.#token)) {
      return redacted.replaceAll(this.#token, REDACTED);
    }
    return redacted;
  }

  #sanitizeCause(err: unknown): unknown {
    const safe = redactSensitive(err);
    if (this.#token) {
      return stripLiteralSecret(safe, this.#token);
    }
    return safe;
  }
}
