import { Ipv6ModeSchema, isValidIpv6, normalizeHost } from '@nodecheck/shared';
import { type Logger, REDACTED, redactSensitive } from '../security/redact';
import {
  SsrfBlockedError,
  assertSafePublicUrl,
  safeFetchWithRedirects,
} from '../security/ssrf';
import {
  type AdapterContext,
  type CheckType,
  type Ipv6Mode,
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
  type ProviderType,
  type SubmitCheckRequest,
  type SubmitCheckResult,
} from './types';

export const DEFAULT_ASYNC_CREDIT_RESULT_TTL_SEC = 1800;
export const DEFAULT_ASYNC_CREDIT_MIN_POLL_SEC = 10;

const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;
const MAX_REQUEST_TIMEOUT_MS = 30_000;
const MAX_RESPONSE_BYTES = 512 * 1024;
const MAX_ERROR_DETAIL_LEN = 500;

export interface AsyncCreditAuthConfig {
  headerName?: string;
  headerPrefix?: string;
  queryParam?: string;
  idempotencyHeader: string;
  requestIdHeader?: string;
  extraHeaders?: Record<string, string>;
}

export interface AsyncCreditEndpointConfig {
  listProbesPath: string;
  listProbesExtraPaths?: ReadonlyArray<string>;
  listProbesMethod: 'GET' | 'POST';
  getQuotaPath: string;
  getQuotaMethod: 'GET' | 'POST';
  submitTaskPath: string;
  submitStyle?: 'json_body' | 'query_per_type';
  pollResultPath: string;
  pollResultMethod: 'GET' | 'POST';
  pollTaskIdQueryParam?: string;
}

export interface AsyncCreditFieldMapper {
  checkTypeField: string;
  targetField: string;
  portField: string;
  sniField: string;
  ipVersionField: string;
  timeoutMsField: string;
  probeCodesField: string;
  probeGroupsField: string;
  limitPerGroupField: string;
  idempotencyKeyField?: string;
  pollTaskIdField: string;

  checkTypeValues: Record<CheckType, string>;
  probeGroupValues: Record<ProbeGroup, string>;

  envelopeCodeField: string;
  envelopeMessageField: string;
  envelopeDataField: string;
  successCodes: ReadonlyArray<number | string>;

  quotaExhaustedCodes: ReadonlyArray<number | string>;
  rateLimitedCodes: ReadonlyArray<number | string>;
  expiredTaskCodes: ReadonlyArray<number | string>;
  targetErrorCodes: ReadonlyArray<number | string>;
  probeUnavailableCodes: ReadonlyArray<number | string>;

  taskIdResponseKeys: ReadonlyArray<string>;
  estimatedCreditsKeys: ReadonlyArray<string>;
  statusKeys: ReadonlyArray<string>;
  resultsKeys: ReadonlyArray<string>;
  actualCreditsKeys: ReadonlyArray<string>;
  expiredFlagKeys: ReadonlyArray<string>;
  createdAtKeys: ReadonlyArray<string>;
  expiresAtKeys: ReadonlyArray<string>;
  retryAfterKeys: ReadonlyArray<string>;
  expectedProbesKeys: ReadonlyArray<string>;

  remainingCreditsKeys: ReadonlyArray<string>;
  totalCreditsKeys: ReadonlyArray<string>;
  rateLimitLimitKeys: ReadonlyArray<string>;
  rateLimitRemainingKeys: ReadonlyArray<string>;
  rateLimitResetKeys: ReadonlyArray<string>;

  probesListKeys: ReadonlyArray<string>;
}

export const DEFAULT_ASYNC_CREDIT_AUTH: Readonly<AsyncCreditAuthConfig> = {
  headerName: 'Authorization',
  headerPrefix: 'Bearer ',
  idempotencyHeader: 'X-Idempotency-Key',
};

export const DEFAULT_ASYNC_CREDIT_ENDPOINTS: Readonly<AsyncCreditEndpointConfig> = {
  listProbesPath: '/nodes',
  listProbesMethod: 'GET',
  getQuotaPath: '/quota',
  getQuotaMethod: 'GET',
  submitTaskPath: '/tasks',
  submitStyle: 'json_body',
  pollResultPath: '/tasks/{taskId}',
  pollResultMethod: 'GET',
};

export const DEFAULT_ASYNC_CREDIT_FIELD_MAPPER: Readonly<AsyncCreditFieldMapper> = {
  checkTypeField: 'type',
  targetField: 'target',
  portField: 'port',
  sniField: 'sni',
  ipVersionField: 'ip_version',
  timeoutMsField: 'timeout_ms',
  probeCodesField: 'node_ids',
  probeGroupsField: 'isp_groups',
  limitPerGroupField: 'limit_per_group',
  pollTaskIdField: 'task_id',

  checkTypeValues: {
    tcping: 'tcp',
    icmp_ping: 'ping',
    dns: 'dns',
    tls_sni: 'ssl',
  },
  probeGroupValues: {
    cn_ct: 'ct',
    cn_cu: 'cu',
    cn_cm: 'cm',
    overseas: 'overseas',
    other: 'other',
  },

  envelopeCodeField: 'code',
  envelopeMessageField: 'msg',
  envelopeDataField: 'data',
  successCodes: [0, 200, '0', '200', 'ok', 'OK', 'success'],

  quotaExhaustedCodes: [
    402,
    10002,
    40002,
    'QUOTA_EXHAUSTED',
    'INSUFFICIENT_QUOTA',
    'INSUFFICIENT_CREDITS',
    'INSUFFICIENT_BALANCE',
  ],
  rateLimitedCodes: [429, 10029, 40029, 'RATE_LIMITED', 'TOO_MANY_REQUESTS'],
  expiredTaskCodes: [404, 410, 4041, 10404, 40410, 'TASK_EXPIRED', 'EXPIRED', 'NOT_FOUND'],
  targetErrorCodes: [40001, 'INVALID_TARGET', 'TARGET_UNREACHABLE'],
  probeUnavailableCodes: [1002, 40003, 'NO_PROBES', 'PROBE_UNAVAILABLE'],

  taskIdResponseKeys: ['task_id', 'taskId', 'id'],
  estimatedCreditsKeys: ['estimated_credits', 'estimatedCredits', 'max_node', 'cost', 'credits'],
  statusKeys: ['status', 'state', 'task_status', 'taskStatus'],
  resultsKeys: ['results', 'items', 'list', 'probes', 'nodes'],
  actualCreditsKeys: ['actual_credits', 'actualCredits', 'used_credits', 'usedCredits', 'cost', 'credits'],
  expiredFlagKeys: ['expired', 'is_expired', 'isExpired'],
  createdAtKeys: ['created_at', 'createdAt', 'submitted_at', 'submittedAt'],
  expiresAtKeys: ['expires_at', 'expiresAt', 'expire_at', 'expireAt'],
  retryAfterKeys: ['retry_after', 'retryAfter', 'retry_after_sec', 'retryAfterSec', 'poll_after'],
  expectedProbesKeys: [
    'total_probes',
    'totalProbes',
    'expected_probes',
    'expectedProbes',
    'probe_count',
    'max_node',
  ],

  remainingCreditsKeys: [
    'available_credits',
    'availableCredits',
    'remaining_credits',
    'remainingCredits',
    'balance',
    'remaining',
    'credits',
    'left',
  ],
  totalCreditsKeys: ['total_credits', 'totalCredits', 'total', 'quota'],
  rateLimitLimitKeys: ['rate_limit', 'rateLimit', 'limit'],
  rateLimitRemainingKeys: ['rate_limit_remaining', 'rateLimitRemaining'],
  rateLimitResetKeys: ['rate_limit_reset', 'rateLimitReset', 'reset'],

  probesListKeys: ['probes', 'nodes', 'list', 'items'],
};

export interface CachedProbeSummary {
  probeCode: string;
  displayName?: string;
  probeGroup: ProbeGroup;
  supportsIpv6?: boolean;
  online?: boolean;
}

export interface AsyncCreditAdapterOptions {
  apiKey?: string | null;
  baseUrl?: string;
  supportsIdempotencyKey?: boolean;
  supportsCustomSniTls?: boolean;
  supportsIpv6?: boolean;
  ipv6Mode?: Ipv6Mode;
  ipv6SupportedProbeCodes?: ReadonlyArray<string>;
  returnsConnectedIp?: boolean;
  resultTtlSec?: number;
  recommendedMinPollSec?: number;
  auth?: Partial<AsyncCreditAuthConfig>;
  endpoints?: Partial<AsyncCreditEndpointConfig>;
  mapper?: Partial<AsyncCreditFieldMapper>;
  defaultProbeCodes?: ReadonlyArray<string>;
  cachedProbes?: ReadonlyArray<CachedProbeSummary>;
  fetchImpl?: typeof fetch;
  logger?: Logger;
}

export interface AsyncCreditProviderSpec<TType extends ProviderType> {
  type: TType;
  displayName: string;
  logPrefix: string;
  probeCodePrefix: string;
  defaultBaseUrl: string;
  defaultReturnsConnectedIp: boolean;
  defaultSupportsIdempotencyKey?: boolean;
  allowSameHostTlsWhenCustomSniDisabled: boolean;
  defaultResultTtlSec?: number;
  defaultRecommendedMinPollSec?: number;
  defaultAuth?: Readonly<AsyncCreditAuthConfig>;
  defaultEndpoints?: Readonly<AsyncCreditEndpointConfig>;
  defaultFieldMapper?: Readonly<AsyncCreditFieldMapper>;
}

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

const MAINLAND_CHINA_COUNTRIES = new Set(['CN', 'CHN', 'CHINA', '中国', '中国大陆', '大陆']);

const OVERSEAS_EXPLICIT_RE =
  /\b(?:overseas|global|foreign|intl|international)\b|海外|国外|境外|港澳台/i;
const OVERSEAS_REGION_RE =
  /(?:海外|国外|境外|港澳台|香港|澳门|澳門|台湾|臺灣|\bhong\s*kong\b|\bmacau?\b|\btaiwan\b)/i;
const OVERSEAS_COUNTRY_NAME_RE =
  /(?:美国|日本|新加坡|韩国|德国|英国|法国|加拿大|澳大利亚|荷兰|俄罗斯|印度|西班牙|泰国|巴西|芬兰|保加利亚|瑞士|瑞典|意大利|越南|马来西亚|菲律宾|印尼|印度尼西亚|土耳其|阿联酋|波兰|奥地利|比利时|爱尔兰|墨西哥|智利|南非|新西兰)/;

const CT_ISP_RE = /\b(?:cn_ct|ct|ctcc|telecom|china\s*telecom|chinatelecom|chinanet|cn2)\b|电信/i;
const CU_ISP_RE = /\b(?:cn_cu|cu|cucc|unicom|china\s*unicom|chinaunicom|china169|cncgroup|cuii)\b|联通/i;
const CM_ISP_RE = /\b(?:cn_cm|cm|cmcc|mobile|china\s*mobile|chinamobile|cmnet|cmi|tietong)\b|移动|铁通/i;

const CT_NAME_RE = /\b(?:cn_ct|ctcc|china\s*telecom|chinatelecom|chinanet)\b|电信/i;
const CU_NAME_RE = /\b(?:cn_cu|cucc|china\s*unicom|chinaunicom)\b|联通/i;
const CM_NAME_RE = /\b(?:cn_cm|cmcc|china\s*mobile|chinamobile)\b|移动|铁通/i;

const QUOTA_EXHAUSTED_MSG_RE =
  /(?:quota|credit|credits|balance|points?).*(?:exhausted|insufficient|empty|exceeded|depleted|not\s+enough|low|zero)|(?:insufficient|no|out\s+of)\s+(?:quota|credit|credits|balance)|\b(?:subscription|plan)\s+expired\b|额度不足|余额不足|点数不足|次数不足|配额不足|配额已用完|额度已用完|积分不足|套餐(?:已过期|过期)/i;
const RATE_LIMITED_MSG_RE =
  /(?:rate\s*limit|too\s+many\s+requests|throttl|频率(?:过高|超限|限制)|请求(?:过于)?频繁|限流)/i;
const EXPIRED_MSG_RE =
  /(?:expired|not\s*found|ttl|gone|已过期|结果已过期|任务不存在|任务已失效|超过\s*30\s*分钟|过期)/i;
const AUTH_OR_WHITELIST_MSG_RE =
  /\b(?:auth(?:entication|orization)?|unauthori[sz]ed|permission|access\s+(?:denied|forbidden)|(?:client|ip|account|request)\s+forbidden|whitelist|allowlist|ip\s+not\s+(?:allowed|in\s+whitelist)|invalid\s+(?:api\s*key|token|sign(?:ature)?|secret)|(?:api\s*key|token|sign(?:ature)?|secret|session|account)\s+(?:invalid|error|mismatch|expired)|client\s+ip)\b|白名单|无权限|权限不足|未授权|授权标识|鉴权|认证失败|(?:签名|密钥|令牌|账号|账户)(?:错误|无效|已过期|过期)|禁止访问/i;
const PROBE_UNAVAILABLE_MSG_RE =
  /\b(?:no\s+.*probes?|probe\s*(?:unavailable|offline)|no\s+.*nodes?|no\s+schedulable\s+node)\b|无可用探针|无可用节点|探针不可用|节点不可用|节点无效/i;
const TARGET_ERROR_MSG_RE =
  /\b(?:invalid|illegal|unsupported|malformed|blocked|forbidden|private|reserved|unreachable|bad)\s+(?:target|host|hostname|domain|port|ip(?:\s+address)?)\b|\b(?:target|host|hostname|domain|port)\s+(?:is\s+)?(?:invalid|illegal|required|empty|unreachable|not\s+allowed|malformed|out\s+of\s+range)\b|非法(?:目标|域名|端口|地址|主机)|无效(?:目标|域名|端口|地址|主机)|(?:目标|域名|端口|主机)(?:无效|非法|格式错误|不可达|不能为空|不合法)/i;

const TIMEOUT_TEXT_RE = /\b(?:timed?\s*out|timeout|deadline\s*exceeded|ping_no_reply)\b|超时/i;
const PROBE_ERR_TEXT_RE =
  /\b(?:probe\s*(?:error|offline|internal|disconnected)|node\s*(?:error|offline)|internal\s*error|permission\s*denied|failed\s*to\s*spawn|socket\s*error|no\s+schedulable\s+node)\b|探针离线|探针异常|探针故障|节点离线|节点故障/i;

const IPV4_WITH_OPT_PORT_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d{1,5})?$/;
const IPV6_BRACKETED_WITH_PORT_RE = /^\[([0-9a-fA-F:.]+)\](?::\d{1,5})?$/;
const IPV6_CHARS_RE = /^[0-9a-fA-F:.]{2,45}$/;

export interface CnProbeGroupInput {
  nodeId?: number | null;
  probeGroup?: string | null;
  group?: string | null;
  country?: string | null;
  region?: string | null;
  province?: string | null;
  city?: string | null;
  isp?: string | null;
  ispCode?: string | null;
  line?: string | null;
  network?: string | null;
  asn?: number | null;
  name?: string | null;
}

export function classifyCnProbeGroup(probe: CnProbeGroupInput): ProbeGroup {
  if (typeof probe.nodeId === 'number' && Number.isFinite(probe.nodeId) && probe.nodeId < 0) {
    return 'overseas';
  }

  const explicitGroups = [probe.probeGroup, probe.group]
    .map((v) => v?.trim())
    .filter((v): v is string => Boolean(v && v.length > 0));

  const structuredIspFields = [probe.ispCode, probe.isp, probe.line, probe.network]
    .map((v) => v?.trim())
    .filter((v): v is string => Boolean(v && v.length > 0));

  // Numeric t.bt.cn isp_code values: 2=电信, 3=移动, 4=联通, 7=海外, 8=港澳台
  const normalizedIspCode = probe.ispCode?.trim();
  if (normalizedIspCode === '7' || normalizedIspCode === '8') {
    return 'overseas';
  }

  for (const raw of [...explicitGroups, ...structuredIspFields]) {
    if (OVERSEAS_EXPLICIT_RE.test(raw)) {
      return 'overseas';
    }
  }

  const country = probe.country?.trim() ?? '';
  if (country.length > 0 && !MAINLAND_CHINA_COUNTRIES.has(country.toUpperCase())) {
    return 'overseas';
  }

  const locationFields = [probe.region, probe.province, probe.city, probe.name]
    .map((v) => v?.trim())
    .filter((v): v is string => Boolean(v && v.length > 0));
  for (const loc of locationFields) {
    if (OVERSEAS_REGION_RE.test(loc) || (!country && OVERSEAS_COUNTRY_NAME_RE.test(loc))) {
      return 'overseas';
    }
  }

  for (const raw of explicitGroups) {
    const lower = raw.toLowerCase();
    if (lower === 'cn_ct') return 'cn_ct';
    if (lower === 'cn_cu') return 'cn_cu';
    if (lower === 'cn_cm') return 'cn_cm';
    if (lower === 'other') return 'other';
  }

  if (normalizedIspCode === '2') return 'cn_ct';
  if (normalizedIspCode === '3') return 'cn_cm';
  if (normalizedIspCode === '4') return 'cn_cu';

  const asn = typeof probe.asn === 'number' && Number.isFinite(probe.asn) ? probe.asn : null;
  if (asn !== null) {
    if (CN_CT_ASNS.has(asn)) return 'cn_ct';
    if (CN_CU_ASNS.has(asn)) return 'cn_cu';
    if (CN_CM_ASNS.has(asn)) return 'cn_cm';
  }

  for (const raw of [...explicitGroups, ...structuredIspFields]) {
    if (CT_ISP_RE.test(raw)) return 'cn_ct';
    if (CU_ISP_RE.test(raw)) return 'cn_cu';
    if (CM_ISP_RE.test(raw)) return 'cn_cm';
  }

  const name = probe.name?.trim() ?? '';
  if (name.length > 0) {
    if (CT_NAME_RE.test(name)) return 'cn_ct';
    if (CU_NAME_RE.test(name)) return 'cn_cu';
    if (CM_NAME_RE.test(name)) return 'cn_cm';
  }

  return 'other';
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function getStringField(obj: Record<string, unknown>, keys: ReadonlyArray<string>): string | null {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string') {
      const trimmed = val.trim();
      if (trimmed.length > 0) {
        return trimmed;
      }
    }
  }
  return null;
}

function getIdField(obj: Record<string, unknown>, keys: ReadonlyArray<string>): string | null {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string') {
      const trimmed = val.trim();
      if (trimmed.length > 0) {
        return trimmed;
      }
    } else if (typeof val === 'number' && Number.isSafeInteger(val)) {
      return String(val);
    }
  }
  return null;
}

function parseFiniteNumber(val: unknown): number | null {
  if (typeof val === 'number' && Number.isFinite(val)) {
    return val;
  }
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
      const num = Number(trimmed);
      return Number.isFinite(num) ? num : null;
    }
  }
  return null;
}

function getNumberField(obj: Record<string, unknown>, keys: ReadonlyArray<string>): number | null {
  for (const key of keys) {
    const parsed = parseFiniteNumber(obj[key]);
    if (parsed !== null) {
      return parsed;
    }
  }
  return null;
}

function getBooleanField(obj: Record<string, unknown>, keys: ReadonlyArray<string>): boolean | null {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'boolean') {
      return val;
    }
    if (val === 1 || val === '1' || val === 'true') {
      return true;
    }
    if (val === 0 || val === '0' || val === 'false') {
      return false;
    }
  }
  return null;
}

function parseNonNegMs(val: unknown): number | null {
  if (typeof val === 'number') {
    return Number.isFinite(val) && val >= 0 ? val : null;
  }
  if (typeof val === 'string') {
    const match = /^\s*(\d+(?:\.\d+)?)\s*(?:ms)?\s*$/i.exec(val);
    if (match) {
      const parsed = Number(match[1]);
      return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
    }
  }
  return null;
}

function parseLossPct(val: unknown): number | null {
  if (typeof val === 'number') {
    if (!Number.isFinite(val)) {
      return null;
    }
    return Math.min(100, Math.max(0, val));
  }
  if (typeof val === 'string') {
    const match = /^\s*(\d+(?:\.\d+)?)\s*%?\s*$/.exec(val);
    if (match) {
      const parsed = Number(match[1]);
      if (Number.isFinite(parsed)) {
        return Math.min(100, Math.max(0, parsed));
      }
    }
  }
  return null;
}

function parseTimestampMs(val: unknown): number | null {
  if (typeof val === 'number' && Number.isFinite(val) && val > 0) {
    return val < 100_000_000_000 ? Math.trunc(val * 1000) : Math.trunc(val);
  }
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (!trimmed) {
      return null;
    }
    if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
      const num = Number(trimmed);
      if (Number.isFinite(num) && num > 0) {
        return num < 100_000_000_000 ? Math.trunc(num * 1000) : Math.trunc(num);
      }
    }
    const parsed = Date.parse(trimmed);
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.trunc(parsed);
    }
  }
  return null;
}

function parseValidIp(raw: unknown): { ip: string; version: 4 | 6 } | null {
  if (typeof raw !== 'string') {
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed === '-' || trimmed.toLowerCase() === 'n/a') {
    return null;
  }

  const v4Match = IPV4_WITH_OPT_PORT_RE.exec(trimmed);
  if (v4Match) {
    const octets = [
      Number(v4Match[1]),
      Number(v4Match[2]),
      Number(v4Match[3]),
      Number(v4Match[4]),
    ];
    if (octets.every((o) => Number.isInteger(o) && o >= 0 && o <= 255)) {
      const ip = octets.join('.');
      if (ip === '0.0.0.0') {
        return null;
      }
      return { ip, version: 4 };
    }
    return null;
  }

  const bracketed = IPV6_BRACKETED_WITH_PORT_RE.exec(trimmed);
  const v6Candidate = bracketed ? bracketed[1]! : trimmed;
  if (
    v6Candidate.includes(':') &&
    IPV6_CHARS_RE.test(v6Candidate) &&
    !v6Candidate.includes(':::') &&
    v6Candidate !== '::'
  ) {
    const colonCount = (v6Candidate.match(/:/g) ?? []).length;
    const hasSingleDoubleColon =
      v6Candidate.includes('::') && v6Candidate.indexOf('::') === v6Candidate.lastIndexOf('::');
    const isFullV6 = colonCount === 7 || (colonCount === 6 && v6Candidate.includes('.'));
    if (colonCount >= 2 && (hasSingleDoubleColon || isFullV6)) {
      return { ip: v6Candidate, version: 6 };
    }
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

function parseRetryAfterSec(
  headers: Headers,
  nowMs: number,
  bodyObj: Record<string, unknown> | null,
  retryAfterKeys: ReadonlyArray<string>,
): number | undefined {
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
    if (rateLimitReset > 1_000_000_000) {
      return Math.max(0, rateLimitReset - Math.floor(nowMs / 1000));
    }
    return rateLimitReset;
  }

  if (bodyObj) {
    const fromBody = getNumberField(bodyObj, retryAfterKeys);
    if (fromBody !== null && fromBody >= 0) {
      return Math.ceil(fromBody);
    }
  }

  return undefined;
}

function stripLiteralSecrets(value: unknown, secrets: readonly string[], depth = 0): unknown {
  if (depth >= 12 || value === null || value === undefined) {
    return value;
  }
  if (typeof value === 'string') {
    let out = value;
    for (const secret of secrets) {
      if (secret.length > 0 && out.includes(secret)) {
        out = out.replaceAll(secret, REDACTED);
      }
    }
    return out;
  }
  if (Array.isArray(value)) {
    return value.map((item) => stripLiteralSecrets(item, secrets, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = stripLiteralSecrets(v, secrets, depth + 1);
    }
    return out;
  }
  return value;
}

function slugSegment(input: string): string {
  const cleaned = input
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return cleaned.length > 0 ? cleaned : 'unknown';
}

function codeMatchesList(code: unknown, list: ReadonlyArray<number | string>): boolean {
  if (typeof code !== 'number' && typeof code !== 'string') {
    return false;
  }
  const normalized = typeof code === 'string' ? code.trim() : code;
  for (const candidate of list) {
    if (candidate === normalized) {
      return true;
    }
    if (
      typeof candidate === 'string' &&
      typeof normalized === 'string' &&
      candidate.toLowerCase() === normalized.toLowerCase()
    ) {
      return true;
    }
    if (String(candidate) === String(normalized)) {
      return true;
    }
  }
  return false;
}

function classifyFailureDetail(rawDetail: string | null): ObservationErrorClass {
  if (rawDetail) {
    if (TIMEOUT_TEXT_RE.test(rawDetail)) {
      return 'timeout';
    }
    if (PROBE_ERR_TEXT_RE.test(rawDetail)) {
      return 'probe_error';
    }
  }
  return 'target_unreachable';
}

function buildProbeSelectionPayload(
  selection: ProbeSelection,
  mapper: AsyncCreditFieldMapper,
): { fields: Record<string, unknown>; requestedProbes: number } {
  if (selection.probeCodes && selection.probeCodes.length > 0) {
    const cleaned = selection.probeCodes
      .map((code) => code.trim())
      .filter((code) => code.length > 0);
    if (cleaned.length > 0) {
      return {
        fields: {
          [mapper.probeCodesField]: cleaned,
        },
        requestedProbes: cleaned.length,
      };
    }
  }

  const limitPerGroup = Math.min(20, Math.max(1, Math.trunc(selection.limitPerGroup ?? 1)));
  const uniqueGroups = Array.from(new Set(selection.groups ?? []));
  const groupsToUse: ProbeGroup[] = uniqueGroups.length > 0 ? uniqueGroups : ['cn_ct'];
  const mappedGroups = groupsToUse.map((g) => mapper.probeGroupValues[g]);

  return {
    fields: {
      [mapper.probeGroupsField]: mappedGroups,
      [mapper.limitPerGroupField]: limitPerGroup,
    },
    requestedProbes: mappedGroups.length * limitPerGroup,
  };
}

function parseUsToMs(val: unknown): number | null {
  const num = parseFiniteNumber(val);
  if (num === null || num < 0) {
    return null;
  }
  return Math.round(num) / 1000;
}

function extractErrorObjectText(val: unknown): string | null {
  if (typeof val === 'string') {
    const trimmed = val.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (!isPlainObject(val)) {
    return null;
  }
  const code = getIdField(val, ['code', 'error_code', 'errorCode']);
  const primaryMsg = getStringField(val, ['message_v1', 'detail', 'message', 'msg', 'error']);
  const fallbackMsg =
    primaryMsg ?? getStringField(val, ['message', 'msg', 'reason', 'description']);
  const parts: string[] = [];
  if (code) {
    parts.push(code);
  }
  if (fallbackMsg && (!code || !fallbackMsg.includes(code))) {
    parts.push(fallbackMsg);
  }
  return parts.length > 0 ? parts.join(': ') : null;
}

function extractResolvedIpFromObservation(
  item: Record<string, unknown>,
  options: { includeBareIp?: boolean } = {},
): { ip: string; version: 4 | 6 } | null {
  const directKeys = [
    'response_ip',
    'responseIp',
    'resolved_ip',
    'resolvedIp',
    'connected_ip',
    'connectedIp',
    'target_ip',
    'targetIp',
    'server_ip',
    'serverIp',
    'remote_ip',
    'remoteIp',
    ...(options.includeBareIp !== false ? ['ip'] : []),
  ];
  for (const key of directKeys) {
    const parsed = parseValidIp(item[key]);
    if (parsed) {
      return parsed;
    }
  }

  for (const list of [item.answers, item.records, item.ips]) {
    if (!Array.isArray(list)) {
      continue;
    }
    for (const entry of list) {
      if (typeof entry === 'string') {
        const parsed = parseValidIp(entry);
        if (parsed) {
          return parsed;
        }
      } else if (isPlainObject(entry)) {
        const recType = typeof entry.type === 'string' ? entry.type.toUpperCase() : '';
        if (!recType || recType === 'A' || recType === 'AAAA') {
          const parsed =
            parseValidIp(entry.value) ?? parseValidIp(entry.ip) ?? parseValidIp(entry.address);
          if (parsed) {
            return parsed;
          }
        }
      }
    }
  }

  return null;
}

function extractTlsCertSubject(item: Record<string, unknown>): string | null {
  const direct = getStringField(item, [
    'tls_cert_subject',
    'tlsCertSubject',
    'cert_subject',
    'certSubject',
    'subject',
  ]);
  if (direct) {
    return direct;
  }

  for (const nestedKey of ['ssl', 'cert', 'certificate', 'tls']) {
    const nested = item[nestedKey];
    if (isPlainObject(nested)) {
      const sub = getStringField(nested, ['subject', 'common_name', 'commonName', 'cn']);
      if (sub) {
        return sub;
      }
    }
  }

  return null;
}

function mergeAuthConfig(
  defaults: Readonly<AsyncCreditAuthConfig>,
  override?: Partial<AsyncCreditAuthConfig>,
): AsyncCreditAuthConfig {
  const hasOverrideHeader =
    typeof override?.headerName === 'string' && override.headerName.trim().length > 0;
  const hasOverrideQuery = override?.queryParam !== undefined;

  let queryParam: string | undefined;
  if (hasOverrideQuery) {
    const trimmed = typeof override.queryParam === 'string' ? override.queryParam.trim() : '';
    queryParam = trimmed.length > 0 ? trimmed : undefined;
  } else if (hasOverrideHeader) {
    // Switching explicitly to header auth disables default query-param auth unless queryParam is also set
    queryParam = undefined;
  } else {
    queryParam = defaults.queryParam;
  }

  const headerName = hasOverrideHeader
    ? override!.headerName!.trim()
    : queryParam
      ? undefined
      : defaults.headerName;
  const headerPrefix =
    typeof override?.headerPrefix === 'string'
      ? override.headerPrefix
      : (defaults.headerPrefix ?? '');
  const idempotencyHeader =
    typeof override?.idempotencyHeader === 'string' && override.idempotencyHeader.trim().length > 0
      ? override.idempotencyHeader.trim()
      : defaults.idempotencyHeader;
  const requestIdHeader =
    typeof override?.requestIdHeader === 'string' && override.requestIdHeader.trim().length > 0
      ? override.requestIdHeader.trim()
      : defaults.requestIdHeader;

  let extraHeaders: Record<string, string> | undefined;
  const mergedExtra: Record<string, string> = {};
  if (defaults.extraHeaders) {
    Object.assign(mergedExtra, defaults.extraHeaders);
  }
  if (isPlainObject(override?.extraHeaders)) {
    for (const [k, v] of Object.entries(override.extraHeaders)) {
      if (typeof v === 'string' && k.trim().length > 0) {
        mergedExtra[k.trim()] = v;
      }
    }
  }
  if (Object.keys(mergedExtra).length > 0) {
    extraHeaders = mergedExtra;
  }

  return {
    ...(headerName ? { headerName, headerPrefix } : {}),
    ...(queryParam ? { queryParam } : {}),
    idempotencyHeader,
    ...(requestIdHeader ? { requestIdHeader } : {}),
    ...(extraHeaders ? { extraHeaders } : {}),
  };
}

function mergeEndpointConfig(
  defaults: Readonly<AsyncCreditEndpointConfig>,
  override?: Partial<AsyncCreditEndpointConfig>,
): AsyncCreditEndpointConfig {
  const hasOverrideListPath =
    typeof override?.listProbesPath === 'string' && override.listProbesPath.trim().length > 0;
  const listProbesPath = hasOverrideListPath
    ? override!.listProbesPath!.trim()
    : defaults.listProbesPath;

  let listProbesExtraPaths: ReadonlyArray<string> | undefined;
  if (Array.isArray(override?.listProbesExtraPaths)) {
    const filtered = override.listProbesExtraPaths
      .filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
      .map((p) => p.trim());
    listProbesExtraPaths = filtered.length > 0 ? filtered : undefined;
  } else if (!hasOverrideListPath && defaults.listProbesExtraPaths?.length) {
    listProbesExtraPaths = [...defaults.listProbesExtraPaths];
  }

  const hasOverrideSubmitPath =
    typeof override?.submitTaskPath === 'string' && override.submitTaskPath.trim().length > 0;
  const submitTaskPath = hasOverrideSubmitPath
    ? override!.submitTaskPath!.trim()
    : defaults.submitTaskPath;

  const submitStyle: 'json_body' | 'query_per_type' =
    override?.submitStyle === 'json_body' || override?.submitStyle === 'query_per_type'
      ? override.submitStyle
      : hasOverrideSubmitPath && !submitTaskPath.includes('{checkType}')
        ? 'json_body'
        : (defaults.submitStyle ?? 'json_body');

  const pollTaskIdQueryParam =
    typeof override?.pollTaskIdQueryParam === 'string' &&
    override.pollTaskIdQueryParam.trim().length > 0
      ? override.pollTaskIdQueryParam.trim()
      : defaults.pollTaskIdQueryParam;

  return {
    listProbesPath,
    ...(listProbesExtraPaths ? { listProbesExtraPaths } : {}),
    listProbesMethod:
      override?.listProbesMethod === 'GET' || override?.listProbesMethod === 'POST'
        ? override.listProbesMethod
        : defaults.listProbesMethod,
    getQuotaPath:
      typeof override?.getQuotaPath === 'string' && override.getQuotaPath.trim().length > 0
        ? override.getQuotaPath.trim()
        : defaults.getQuotaPath,
    getQuotaMethod:
      override?.getQuotaMethod === 'GET' || override?.getQuotaMethod === 'POST'
        ? override.getQuotaMethod
        : defaults.getQuotaMethod,
    submitTaskPath,
    submitStyle,
    pollResultPath:
      typeof override?.pollResultPath === 'string' && override.pollResultPath.trim().length > 0
        ? override.pollResultPath.trim()
        : defaults.pollResultPath,
    pollResultMethod:
      override?.pollResultMethod === 'GET' || override?.pollResultMethod === 'POST'
        ? override.pollResultMethod
        : defaults.pollResultMethod,
    ...(pollTaskIdQueryParam ? { pollTaskIdQueryParam } : {}),
  };
}

function pickNonEmptyString(val: unknown, fallback: string): string {
  return typeof val === 'string' && val.trim().length > 0 ? val.trim() : fallback;
}

function pickStringArray(
  val: unknown,
  fallback: ReadonlyArray<string>,
): ReadonlyArray<string> {
  if (!Array.isArray(val)) {
    return fallback;
  }
  const filtered = val
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .map((item) => item.trim());
  return filtered.length > 0 ? filtered : fallback;
}

function pickCodeArray(
  val: unknown,
  fallback: ReadonlyArray<number | string>,
): ReadonlyArray<number | string> {
  if (!Array.isArray(val)) {
    return fallback;
  }
  const filtered = val.filter(
    (item): item is number | string =>
      (typeof item === 'number' && Number.isFinite(item)) ||
      (typeof item === 'string' && item.trim().length > 0),
  );
  return filtered.length > 0 ? filtered : fallback;
}

function mergeStringRecord<K extends string>(
  defaults: Readonly<Record<K, string>>,
  override: unknown,
): Record<K, string> {
  const result: Record<K, string> = { ...defaults };
  if (isPlainObject(override)) {
    for (const key of Object.keys(defaults) as K[]) {
      const candidate = override[key];
      if (typeof candidate === 'string' && candidate.trim().length > 0) {
        result[key] = candidate.trim();
      }
    }
  }
  return result;
}

function mergeFieldMapper(
  defaults: Readonly<AsyncCreditFieldMapper>,
  override?: Partial<AsyncCreditFieldMapper>,
): AsyncCreditFieldMapper {
  if (!override) {
    return {
      ...defaults,
      checkTypeValues: { ...defaults.checkTypeValues },
      probeGroupValues: { ...defaults.probeGroupValues },
    };
  }

  return {
    checkTypeField: pickNonEmptyString(override.checkTypeField, defaults.checkTypeField),
    targetField: pickNonEmptyString(override.targetField, defaults.targetField),
    portField: pickNonEmptyString(override.portField, defaults.portField),
    sniField: pickNonEmptyString(override.sniField, defaults.sniField),
    ipVersionField: pickNonEmptyString(override.ipVersionField, defaults.ipVersionField),
    timeoutMsField: pickNonEmptyString(override.timeoutMsField, defaults.timeoutMsField),
    probeCodesField: pickNonEmptyString(override.probeCodesField, defaults.probeCodesField),
    probeGroupsField: pickNonEmptyString(override.probeGroupsField, defaults.probeGroupsField),
    limitPerGroupField: pickNonEmptyString(override.limitPerGroupField, defaults.limitPerGroupField),
    ...(typeof override.idempotencyKeyField === 'string' &&
    override.idempotencyKeyField.trim().length > 0
      ? { idempotencyKeyField: override.idempotencyKeyField.trim() }
      : {}),
    pollTaskIdField: pickNonEmptyString(override.pollTaskIdField, defaults.pollTaskIdField),

    checkTypeValues: mergeStringRecord(defaults.checkTypeValues, override.checkTypeValues),
    probeGroupValues: mergeStringRecord(defaults.probeGroupValues, override.probeGroupValues),

    envelopeCodeField: pickNonEmptyString(override.envelopeCodeField, defaults.envelopeCodeField),
    envelopeMessageField: pickNonEmptyString(
      override.envelopeMessageField,
      defaults.envelopeMessageField,
    ),
    envelopeDataField: pickNonEmptyString(override.envelopeDataField, defaults.envelopeDataField),
    successCodes: pickCodeArray(override.successCodes, defaults.successCodes),

    quotaExhaustedCodes: pickCodeArray(override.quotaExhaustedCodes, defaults.quotaExhaustedCodes),
    rateLimitedCodes: pickCodeArray(override.rateLimitedCodes, defaults.rateLimitedCodes),
    expiredTaskCodes: pickCodeArray(override.expiredTaskCodes, defaults.expiredTaskCodes),
    targetErrorCodes: pickCodeArray(override.targetErrorCodes, defaults.targetErrorCodes),
    probeUnavailableCodes: pickCodeArray(
      override.probeUnavailableCodes,
      defaults.probeUnavailableCodes,
    ),

    taskIdResponseKeys: pickStringArray(override.taskIdResponseKeys, defaults.taskIdResponseKeys),
    estimatedCreditsKeys: pickStringArray(
      override.estimatedCreditsKeys,
      defaults.estimatedCreditsKeys,
    ),
    statusKeys: pickStringArray(override.statusKeys, defaults.statusKeys),
    resultsKeys: pickStringArray(override.resultsKeys, defaults.resultsKeys),
    actualCreditsKeys: pickStringArray(override.actualCreditsKeys, defaults.actualCreditsKeys),
    expiredFlagKeys: pickStringArray(override.expiredFlagKeys, defaults.expiredFlagKeys),
    createdAtKeys: pickStringArray(override.createdAtKeys, defaults.createdAtKeys),
    expiresAtKeys: pickStringArray(override.expiresAtKeys, defaults.expiresAtKeys),
    retryAfterKeys: pickStringArray(override.retryAfterKeys, defaults.retryAfterKeys),
    expectedProbesKeys: pickStringArray(override.expectedProbesKeys, defaults.expectedProbesKeys),

    remainingCreditsKeys: pickStringArray(
      override.remainingCreditsKeys,
      defaults.remainingCreditsKeys,
    ),
    totalCreditsKeys: pickStringArray(override.totalCreditsKeys, defaults.totalCreditsKeys),
    rateLimitLimitKeys: pickStringArray(override.rateLimitLimitKeys, defaults.rateLimitLimitKeys),
    rateLimitRemainingKeys: pickStringArray(
      override.rateLimitRemainingKeys,
      defaults.rateLimitRemainingKeys,
    ),
    rateLimitResetKeys: pickStringArray(override.rateLimitResetKeys, defaults.rateLimitResetKeys),

    probesListKeys: pickStringArray(override.probesListKeys, defaults.probesListKeys),
  };
}

/**
 * Shared base adapter for async per-probe-credit Open API providers (BT Probe, TCPTest).
 * Keeps credentials strictly inside ES `#private` fields, validates outbound URLs via
 * `assertSafePublicUrl` + `safeFetchWithRedirects(maxRedirects: 0)`, never blind-retries
 * uncertain paid submissions (`SUBMIT_TIMEOUT_UNCERTAIN`), and normalizes probe responses.
 */
export class AsyncCreditProviderAdapter<TType extends ProviderType>
  implements ProbeProviderAdapter
{
  readonly type: TType;

  readonly #displayName: string;
  readonly #logPrefix: string;
  readonly #probeCodePrefix: string;
  readonly #allowSameHostTlsWhenCustomSniDisabled: boolean;
  readonly #apiKey: string | null;
  readonly #secretNeedles: readonly string[];
  readonly #baseUrl: string;
  readonly #supportsIdempotencyKey: boolean;
  readonly #supportsCustomSniTls: boolean;
  readonly #ipv6Mode: Ipv6Mode;
  readonly #ipv6SupportedProbeCodes: readonly string[];
  readonly #ipv6SupportedProbeCodeSet: ReadonlySet<string>;
  readonly #returnsConnectedIp: boolean;
  readonly #resultTtlSec: number;
  readonly #recommendedMinPollSec: number;
  readonly #auth: AsyncCreditAuthConfig;
  readonly #endpoints: AsyncCreditEndpointConfig;
  readonly #mapper: AsyncCreditFieldMapper;
  readonly #fetchImpl: typeof fetch;
  readonly #logger?: Logger;
  readonly #defaultProbeCodes: readonly string[];
  #cachedProbes: CachedProbeSummary[];
  #inflightProbeRefresh: Promise<ProbeCatalogItem[]> | null = null;

  constructor(spec: AsyncCreditProviderSpec<TType>, options: AsyncCreditAdapterOptions = {}) {
    this.type = spec.type;
    this.#displayName = spec.displayName;
    this.#logPrefix = spec.logPrefix;
    this.#probeCodePrefix = spec.probeCodePrefix;
    this.#allowSameHostTlsWhenCustomSniDisabled = spec.allowSameHostTlsWhenCustomSniDisabled;

    const trimmedKey = options.apiKey?.trim() ?? '';
    this.#apiKey = trimmedKey.length > 0 ? trimmedKey : null;
    const needles = new Set<string>();
    if (this.#apiKey) {
      needles.add(this.#apiKey);
      needles.add(encodeURIComponent(this.#apiKey));
    }
    this.#secretNeedles = [...needles].sort((a, b) => b.length - a.length);

    this.#baseUrl = (options.baseUrl ?? spec.defaultBaseUrl).trim().replace(/\/+$/, '');
    this.#supportsIdempotencyKey =
      options.supportsIdempotencyKey !== undefined
        ? options.supportsIdempotencyKey === true
        : spec.defaultSupportsIdempotencyKey === true;
    this.#supportsCustomSniTls = options.supportsCustomSniTls === true;
    const parsedIpv6Mode = Ipv6ModeSchema.safeParse(options.ipv6Mode);
    this.#ipv6Mode = parsedIpv6Mode.success
      ? parsedIpv6Mode.data
      : options.supportsIpv6 === true
        ? 'native_param'
        : 'disabled';
    this.#returnsConnectedIp =
      options.returnsConnectedIp !== undefined
        ? options.returnsConnectedIp === true
        : spec.defaultReturnsConnectedIp;

    const defaultTtl = spec.defaultResultTtlSec ?? DEFAULT_ASYNC_CREDIT_RESULT_TTL_SEC;
    this.#resultTtlSec =
      typeof options.resultTtlSec === 'number' &&
      Number.isSafeInteger(options.resultTtlSec) &&
      options.resultTtlSec > 0
        ? options.resultTtlSec
        : defaultTtl;

    const defaultPollSec = spec.defaultRecommendedMinPollSec ?? DEFAULT_ASYNC_CREDIT_MIN_POLL_SEC;
    this.#recommendedMinPollSec =
      typeof options.recommendedMinPollSec === 'number' &&
      Number.isSafeInteger(options.recommendedMinPollSec) &&
      options.recommendedMinPollSec > 0
        ? options.recommendedMinPollSec
        : defaultPollSec;

    this.#auth = mergeAuthConfig(spec.defaultAuth ?? DEFAULT_ASYNC_CREDIT_AUTH, options.auth);
    this.#endpoints = mergeEndpointConfig(
      spec.defaultEndpoints ?? DEFAULT_ASYNC_CREDIT_ENDPOINTS,
      options.endpoints,
    );
    this.#mapper = mergeFieldMapper(
      spec.defaultFieldMapper ?? DEFAULT_ASYNC_CREDIT_FIELD_MAPPER,
      options.mapper,
    );
    this.#fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.#logger = options.logger;
    this.#defaultProbeCodes = Array.isArray(options.defaultProbeCodes)
      ? Array.from(
          new Set(
            options.defaultProbeCodes
              .map((code) => this.#normalizeProbeCodeForQuery(String(code)))
              .filter((code) => code.length > 0),
          ),
        )
      : [];
    this.#ipv6SupportedProbeCodes = Array.isArray(options.ipv6SupportedProbeCodes)
      ? Array.from(
          new Set(
            options.ipv6SupportedProbeCodes
              .map((code) => this.#normalizeProbeCodeForQuery(String(code)))
              .filter((code) => code.length > 0),
          ),
        )
      : [];
    this.#ipv6SupportedProbeCodeSet = new Set(this.#ipv6SupportedProbeCodes);
    this.#cachedProbes = Array.isArray(options.cachedProbes)
      ? options.cachedProbes.map((p) => ({
          probeCode: p.probeCode,
          ...(p.displayName !== undefined ? { displayName: p.displayName } : {}),
          probeGroup: p.probeGroup,
          ...(p.supportsIpv6 !== undefined ? { supportsIpv6: p.supportsIpv6 } : {}),
          online: p.online,
        }))
      : [];
  }

  #hasAnyIpv6CapableProbe(): boolean {
    const requireNumeric = this.#endpoints.submitStyle === 'query_per_type';
    for (const code of this.#ipv6SupportedProbeCodes) {
      if (!requireNumeric || this.#isValidQueryNodeId(code)) {
        return true;
      }
    }
    for (const p of this.#cachedProbes) {
      if (p.online === false || p.supportsIpv6 !== true) {
        continue;
      }
      const normalized = this.#normalizeProbeCodeForQuery(p.probeCode);
      if (normalized.length > 0 && (!requireNumeric || this.#isValidQueryNodeId(normalized))) {
        return true;
      }
    }
    return false;
  }

  getCapabilities(): ProviderCapabilities {
    const effectiveSupportsIpv6 =
      this.#ipv6Mode === 'native_param'
        ? true
        : this.#ipv6Mode === 'literal_pass_through'
          ? this.#hasAnyIpv6CapableProbe()
          : false;
    return {
      supportsTcpPing: true,
      supportsIcmpPing: true,
      supportsDns: true,
      supportsCustomSniTls: this.#supportsCustomSniTls,
      supportsIpv6: effectiveSupportsIpv6,
      returnsConnectedIp: this.#returnsConnectedIp,
      supportsIdempotencyKey: this.#supportsIdempotencyKey,
      billingModel: 'per_probe_credit',
      resultTtlSec: this.#resultTtlSec,
      recommendedMinPollSec: this.#recommendedMinPollSec,
    };
  }

  async listProbes(ctx: AdapterContext): Promise<ProbeCatalogItem[]> {
    return this.#listProbesInternal(ctx);
  }

  async #listProbesInternal(
    ctx: AdapterContext,
    timeoutMs?: number,
    opts?: { pathsOverride?: ReadonlyArray<string> },
  ): Promise<ProbeCatalogItem[]> {
    const pathsToFetch = opts?.pathsOverride
      ? [...opts.pathsOverride]
      : [this.#endpoints.listProbesPath, ...(this.#endpoints.listProbesExtraPaths ?? [])];

    const seenExactKeys = new Set<string>();
    const seenCodes = new Map<string, number>();
    const catalog: ProbeCatalogItem[] = [];

    for (let pathIdx = 0; pathIdx < pathsToFetch.length; pathIdx += 1) {
      const fetchPath = pathsToFetch[pathIdx]!;
      const { status, data: raw } = await this.#requestJson<unknown>(
        this.#endpoints.listProbesMethod,
        fetchPath,
        {
          ctx,
          body: this.#endpoints.listProbesMethod === 'POST' ? '{}' : undefined,
          timeoutMs,
          isSubmit: false,
        },
      );

      const list = this.#extractProbeList(raw);
      if (!list) {
        if (pathIdx === 0) {
          throw new ProviderError(
            'PROVIDER_OUTAGE',
            `${this.#displayName} listProbes returned non-array payload`,
            {
              httpStatus: status,
              providerType: this.type,
            },
          );
        }
        continue;
      }

      for (let i = 0; i < list.length; i += 1) {
        const entry = list[i];
        if (!isPlainObject(entry)) {
          continue;
        }

        const rawCountry = getStringField(entry, ['country', 'country_code', 'countryCode']);
        const rawRegion = getStringField(entry, ['region', 'province', 'state', 'area']);
        const city = getStringField(entry, ['city']);
        const isp = getStringField(entry, ['isp', 'isp_name', 'ispName', 'line', 'network']);
        const ispCode = getIdField(entry, ['isp_code', 'ispCode']);
        const nodeIdNum = getNumberField(entry, ['node_id', 'nodeId', 'id']);
        const name = getStringField(entry, [
          'display_name',
          'displayName',
          'node_name',
          'nodeName',
          'name',
          'label',
        ]);
        const asn = getNumberField(entry, ['asn']);

        const probeGroup = classifyCnProbeGroup({
          nodeId: nodeIdNum,
          probeGroup: getStringField(entry, ['probe_group', 'probeGroup']),
          group: getStringField(entry, ['group']),
          country: rawCountry,
          region: rawRegion,
          city,
          isp,
          ispCode,
          network: getStringField(entry, ['network']),
          asn,
          name,
        });

        const explicitId = getIdField(entry, [
          'probe_code',
          'probeCode',
          'node_id',
          'nodeId',
          'probe_id',
          'probeId',
          'id',
        ]);

        const region = rawRegion ?? (name && isp && !city ? name : null);

        let country: string | null = rawCountry ? rawCountry.toUpperCase() : null;
        if (!country) {
          if (ispCode === '2' || ispCode === '3' || ispCode === '4') {
            country = 'CN';
          } else if (ispCode === '8' || (name && /香港|台湾|臺灣|澳门|澳門/.test(name))) {
            if (name?.includes('香')) country = 'HK';
            else if (name?.includes('台') || name?.includes('臺')) country = 'TW';
            else if (name?.includes('澳')) country = 'MO';
          }
        }

        const supportsIpv6 =
          getBooleanField(entry, ['supports_ipv6', 'supportsIpv6', 'ipv6']) ?? false;

        let online = getBooleanField(entry, ['online', 'is_online', 'isOnline', 'available']);
        if (online === null) {
          const itemStatus = getStringField(entry, ['status'])?.toLowerCase();
          online = !(
            itemStatus === 'offline' ||
            itemStatus === 'disabled' ||
            itemStatus === 'inactive'
          );
        }

        // Deduplicate exact repeated parent node IDs across main + extra listProbes paths
        // while still extracting any nested `citys` / `cities` child nodes (e.g. t.bt.cn ?area=city).
        const skipParentDuplicate = pathIdx > 0 && Boolean(explicitId && seenExactKeys.has(explicitId));
        if (!skipParentDuplicate) {
          if (explicitId) {
            seenExactKeys.add(explicitId);
          }

          const baseCode =
            explicitId ??
            `${this.#probeCodePrefix}:${probeGroup}:${slugSegment(city ?? name ?? `probe-${i + 1}`)}`;
          const count = (seenCodes.get(baseCode) ?? 0) + 1;
          seenCodes.set(baseCode, count);
          const probeCode = count === 1 ? baseCode : `${baseCode}:${count}`;

          let displayName: string;
          if (name && isp && !name.includes(isp) && !rawRegion && !city) {
            displayName = `${name} ${isp}`;
          } else {
            displayName =
              name ?? ([city, isp].filter((p): p is string => Boolean(p)).join(' ') || probeCode);
          }

          catalog.push({
            probeCode,
            displayName,
            country,
            region,
            city,
            isp,
            asn,
            probeGroup,
            supportsIpv6,
            online,
          });
        }

        // Unpack nested city nodes returned by t.bt.cn `/nodes?area=city` (`entry.citys`)
        const rawCities = Array.isArray(entry.citys)
          ? entry.citys
          : Array.isArray(entry.cities)
            ? entry.cities
            : null;
        if (rawCities && rawCities.length > 0) {
          const parentRegion = region ?? name;
          for (const rawCity of rawCities) {
            if (!isPlainObject(rawCity)) {
              continue;
            }
            const cityExplicitId = getIdField(rawCity, [
              'probe_code',
              'probeCode',
              'node_id',
              'nodeId',
              'probe_id',
              'probeId',
              'id',
            ]);
            if (!cityExplicitId || seenExactKeys.has(cityExplicitId)) {
              continue;
            }
            seenExactKeys.add(cityExplicitId);
            seenCodes.set(cityExplicitId, (seenCodes.get(cityExplicitId) ?? 0) + 1);

            const cityName = getStringField(rawCity, [
              'display_name',
              'displayName',
              'node_name',
              'nodeName',
              'name',
              'city',
            ]);
            const baseLoc =
              parentRegion && cityName
                ? cityName.startsWith(parentRegion)
                  ? cityName
                  : `${parentRegion} ${cityName}`
                : (cityName ?? parentRegion ?? cityExplicitId);
            const cityDisplayName =
              isp && !baseLoc.includes(isp) ? `${baseLoc} ${isp}` : baseLoc;

            const cityIpv6 =
              getBooleanField(rawCity, ['supports_ipv6', 'supportsIpv6', 'ipv6']) ?? supportsIpv6;
            const cityOnline =
              getBooleanField(rawCity, ['online', 'is_online', 'isOnline', 'available']) ?? online;

            catalog.push({
              probeCode: cityExplicitId,
              displayName: cityDisplayName,
              country,
              region: parentRegion,
              city: cityName,
              isp,
              asn,
              probeGroup,
              supportsIpv6: cityIpv6,
              online: cityOnline,
            });
          }
        }
      }
    }

    if (catalog.length > 0) {
      if (opts?.pathsOverride) {
        // Merge freshly fetched entries with any valid existing cached entries by probeCode
        const merged = new Map<string, CachedProbeSummary>();
        for (const existing of this.#cachedProbes) {
          if (this.#isValidQueryNodeId(this.#normalizeProbeCodeForQuery(existing.probeCode))) {
            merged.set(existing.probeCode, existing);
          }
        }
        for (const p of catalog) {
          merged.set(p.probeCode, {
            probeCode: p.probeCode,
            displayName: p.displayName,
            probeGroup: p.probeGroup,
            supportsIpv6: p.supportsIpv6,
            online: p.online,
          });
        }
        this.#cachedProbes = [...merged.values()];
      } else {
        this.#cachedProbes = catalog.map((p) => ({
          probeCode: p.probeCode,
          displayName: p.displayName,
          probeGroup: p.probeGroup,
          supportsIpv6: p.supportsIpv6,
          online: p.online,
        }));
      }
    }

    return catalog;
  }

  async getQuota(ctx: AdapterContext): Promise<ProviderQuotaSnapshot | null> {
    const { status, headers, data: raw } = await this.#requestJson<unknown>(
      this.#endpoints.getQuotaMethod,
      this.#endpoints.getQuotaPath,
      {
        ctx,
        body: this.#endpoints.getQuotaMethod === 'POST' ? '{}' : undefined,
        isSubmit: false,
      },
    );

    const payload = this.#unwrapObjectPayload(raw);
    if (!payload) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `${this.#displayName} getQuota returned non-object payload`,
        {
          httpStatus: status,
          providerType: this.type,
        },
      );
    }

    const remainingCredits = getNumberField(payload, this.#mapper.remainingCreditsKeys);
    const totalCredits = getNumberField(payload, this.#mapper.totalCreditsKeys);
    const rateLimitLimit =
      getNumberField(payload, this.#mapper.rateLimitLimitKeys) ??
      parseNonNegativeIntHeader(headers, 'X-RateLimit-Limit') ??
      null;
    const rateLimitRemaining =
      getNumberField(payload, this.#mapper.rateLimitRemainingKeys) ??
      parseNonNegativeIntHeader(headers, 'X-RateLimit-Remaining') ??
      null;
    const rateLimitResetSec =
      getNumberField(payload, this.#mapper.rateLimitResetKeys) ??
      parseNonNegativeIntHeader(headers, 'X-RateLimit-Reset') ??
      null;

    if (
      remainingCredits === null &&
      totalCredits === null &&
      rateLimitLimit === null &&
      rateLimitRemaining === null
    ) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `${this.#displayName} getQuota returned invalid payload`,
        {
          httpStatus: status,
          providerType: this.type,
        },
      );
    }

    const sanitizedRaw = this.#sanitizeValue(payload);

    return {
      billingModel: 'per_probe_credit',
      remainingCredits,
      totalCredits,
      rateLimitLimit,
      rateLimitRemaining,
      rateLimitResetSec,
      authenticated: this.#apiKey !== null,
      raw: isPlainObject(sanitizedRaw) ? sanitizedRaw : undefined,
      syncedAt: ctx.nowMs ?? Date.now(),
    };
  }

  #normalizeProbeCodeForQuery(rawCode: string): string {
    const trimmed = rawCode.trim();
    const prefix = `${this.#probeCodePrefix}:`;
    if (trimmed.toLowerCase().startsWith(prefix.toLowerCase())) {
      return trimmed.slice(prefix.length).trim();
    }
    return trimmed;
  }

  #isValidQueryNodeId(code: string): boolean {
    return /^-?[1-9]\d*$/.test(code);
  }

  async #refreshProbesForSubmit(
    ctx: AdapterContext,
    groupsToUse: readonly ProbeGroup[],
    timeoutMs?: number,
  ): Promise<void> {
    if (this.#inflightProbeRefresh) {
      await this.#inflightProbeRefresh;
      return;
    }

    // For lazy auto-resolution inside submitCheck, fetch base province nodes plus
    // overseas nodes only when requested (skip area=city to save subrequests/latency).
    const paths: string[] = [this.#endpoints.listProbesPath];
    if (groupsToUse.includes('overseas')) {
      const overseaPath = (this.#endpoints.listProbesExtraPaths ?? []).find((p) =>
        /area=oversea/i.test(p),
      );
      if (overseaPath && !paths.includes(overseaPath)) {
        paths.push(overseaPath);
      }
    }

    const promise = this.#listProbesInternal(ctx, timeoutMs, { pathsOverride: paths });
    this.#inflightProbeRefresh = promise;
    try {
      await promise;
    } finally {
      if (this.#inflightProbeRefresh === promise) {
        this.#inflightProbeRefresh = null;
      }
    }
  }

  #selectNumericIdsFromCache(
    groupsToUse: readonly ProbeGroup[],
    limitPerGroup: number,
  ): { selectedIds: string[]; missingGroups: ProbeGroup[]; validCachedCount: number } {
    const validCached = this.#cachedProbes
      .filter((p) => p.online !== false)
      .map((p) => ({
        probeGroup: p.probeGroup,
        code: this.#normalizeProbeCodeForQuery(p.probeCode),
      }))
      .filter((p) => this.#isValidQueryNodeId(p.code));

    const selectedIds: string[] = [];
    const missingGroups: ProbeGroup[] = [];
    const seen = new Set<string>();

    for (const group of groupsToUse) {
      const candidates = validCached
        .filter((p) => p.probeGroup === group)
        .map((p) => p.code)
        .sort((a, b) => Math.abs(Number(a)) - Math.abs(Number(b)));

      let picked = 0;
      for (const id of candidates) {
        if (seen.has(id)) {
          continue;
        }
        seen.add(id);
        selectedIds.push(id);
        picked += 1;
        if (picked >= limitPerGroup) {
          break;
        }
      }
      if (picked === 0) {
        missingGroups.push(group);
      }
    }

    return { selectedIds, missingGroups, validCachedCount: validCached.length };
  }

  async #resolveNodeIdsForQuerySubmit(
    ctx: AdapterContext,
    selection: ProbeSelection,
    timeoutMs?: number,
  ): Promise<string[]> {
    // Priority 1: explicit per-task probeCodes
    if (selection.probeCodes && selection.probeCodes.length > 0) {
      const normalized = Array.from(
        new Set(
          selection.probeCodes
            .map((code) => this.#normalizeProbeCodeForQuery(code))
            .filter((code) => code.length > 0),
        ),
      );
      if (normalized.length > 0) {
        return normalized;
      }
    }

    // Priority 2: account-level configured city/region node IDs (zero /nodes subrequests)
    if (this.#defaultProbeCodes.length > 0) {
      const validDefaults = this.#defaultProbeCodes.filter((code) =>
        this.#isValidQueryNodeId(code),
      );
      if (validDefaults.length > 0) {
        return validDefaults;
      }
    }

    const limitPerGroup = Math.min(20, Math.max(1, Math.trunc(selection.limitPerGroup ?? 1)));
    const uniqueGroups = Array.from(new Set(selection.groups ?? []));
    const groupsToUse: ProbeGroup[] = uniqueGroups.length > 0 ? uniqueGroups : ['cn_ct'];

    // Priority 3: cached numeric probe IDs, auto-refreshing if empty, stale/non-numeric, or missing a requested group
    let pick = this.#selectNumericIdsFromCache(groupsToUse, limitPerGroup);
    if (pick.validCachedCount === 0 || pick.missingGroups.length > 0) {
      await this.#refreshProbesForSubmit(ctx, groupsToUse, timeoutMs);
      pick = this.#selectNumericIdsFromCache(groupsToUse, limitPerGroup);
    }

    if (pick.selectedIds.length === 0) {
      throw new ProviderError(
        'PROBE_UNAVAILABLE',
        `${this.#displayName} has no available numeric probes matching groups: ${groupsToUse.join(', ')}`,
        { providerType: this.type },
      );
    }

    return pick.selectedIds;
  }

  #resolveIpv6LiteralTarget(req: SubmitCheckRequest): string | null {
    if (typeof req.resolvedTargetIp === 'string' && req.resolvedTargetIp.trim().length > 0) {
      const normalized = normalizeHost(req.resolvedTargetIp);
      if (isValidIpv6(normalized)) {
        return normalized;
      }
    }
    const normalizedHost = normalizeHost(req.targetHost);
    if (isValidIpv6(normalizedHost)) {
      return normalizedHost;
    }
    return null;
  }

  #resolveIpv6ProbeCodes(selection: ProbeSelection, requireNumeric: boolean): string[] {
    const validExplicitCodes = this.#ipv6SupportedProbeCodes.filter(
      (code) => !requireNumeric || this.#isValidQueryNodeId(code),
    );
    const cachedIpv6Entries = this.#cachedProbes
      .filter((p) => p.online !== false)
      .map((p) => ({
        probeGroup: p.probeGroup,
        code: this.#normalizeProbeCodeForQuery(p.probeCode),
        explicitlyCapable:
          p.supportsIpv6 === true ||
          this.#ipv6SupportedProbeCodeSet.has(this.#normalizeProbeCodeForQuery(p.probeCode)),
      }))
      .filter(
        (p) =>
          p.explicitlyCapable &&
          p.code.length > 0 &&
          (!requireNumeric || this.#isValidQueryNodeId(p.code)),
      );

    const ipv6CapableSet = new Set<string>(validExplicitCodes);
    for (const entry of cachedIpv6Entries) {
      ipv6CapableSet.add(entry.code);
    }

    if (ipv6CapableSet.size === 0) {
      throw new ProviderError(
        'PROBE_UNAVAILABLE',
        `${this.#displayName} has no IPv6-capable probes configured (configure ipv6SupportedProbeCodes or sync IPv6-marked probes)`,
        { providerType: this.type },
      );
    }

    if (selection.probeCodes && selection.probeCodes.length > 0) {
      const matched = Array.from(
        new Set(
          selection.probeCodes
            .map((code) => this.#normalizeProbeCodeForQuery(code))
            .filter((code) => code.length > 0 && ipv6CapableSet.has(code)),
        ),
      );
      if (matched.length === 0) {
        throw new ProviderError(
          'PROBE_UNAVAILABLE',
          `${this.#displayName} requested probeCodes do not include any IPv6-capable probe`,
          { providerType: this.type },
        );
      }
      return matched;
    }

    const limitPerGroup = Math.min(20, Math.max(1, Math.trunc(selection.limitPerGroup ?? 1)));
    const uniqueGroups = Array.from(new Set(selection.groups ?? []));

    if (this.#cachedProbes.length > 0) {
      const selected: string[] = [];
      const seen = new Set<string>();
      const groupsToUse: ProbeGroup[] =
        uniqueGroups.length > 0
          ? uniqueGroups
          : Array.from(new Set(cachedIpv6Entries.map((e) => e.probeGroup)));

      for (const group of groupsToUse) {
        const candidates = cachedIpv6Entries
          .filter((e) => e.probeGroup === group)
          .map((e) => e.code)
          .sort((a, b) => {
            const numA = Number(a);
            const numB = Number(b);
            if (Number.isFinite(numA) && Number.isFinite(numB)) {
              return Math.abs(numA) - Math.abs(numB);
            }
            return a.localeCompare(b);
          });
        let picked = 0;
        for (const code of candidates) {
          if (seen.has(code)) {
            continue;
          }
          seen.add(code);
          selected.push(code);
          picked += 1;
          if (picked >= limitPerGroup) {
            break;
          }
        }
      }

      if (selected.length === 0) {
        throw new ProviderError(
          'PROBE_UNAVAILABLE',
          `${this.#displayName} has no online IPv6-capable probes matching groups: ${groupsToUse.join(', ') || 'any'}`,
          { providerType: this.type },
        );
      }
      return selected;
    }

    if (validExplicitCodes.length === 0) {
      throw new ProviderError(
        'PROBE_UNAVAILABLE',
        `${this.#displayName} has no valid IPv6 probe codes configured`,
        { providerType: this.type },
      );
    }

    const maxTotal = limitPerGroup * Math.max(1, uniqueGroups.length);
    return validExplicitCodes.slice(0, maxTotal);
  }

  async submitCheck(ctx: AdapterContext, req: SubmitCheckRequest): Promise<SubmitCheckResult> {
    const targetHost = req.targetHost.trim();
    if (!targetHost) {
      throw new ProviderError(
        'TARGET_UNREACHABLE',
        `${this.#displayName} targetHost must not be empty`,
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
        `${this.#displayName} tcping requires a valid integer targetPort (1-65535)`,
        { providerType: this.type },
      );
    }

    if (
      req.checkType === 'tls_sni' &&
      req.targetPort !== undefined &&
      (!Number.isInteger(req.targetPort) || req.targetPort < 1 || req.targetPort > 65535)
    ) {
      throw new ProviderError(
        'PROBE_UNAVAILABLE',
        `${this.#displayName} tls_sni requires a valid integer targetPort (1-65535)`,
        { providerType: this.type },
      );
    }

    const targetSni = req.targetSni?.trim() || undefined;
    if (req.checkType === 'tls_sni' && !this.#supportsCustomSniTls) {
      if (!this.#allowSameHostTlsWhenCustomSniDisabled) {
        throw new ProviderError(
          'PROBE_UNAVAILABLE',
          `${this.#displayName} adapter does not support custom SNI TLS probes`,
          { providerType: this.type },
        );
      }
      if (targetSni && targetSni.toLowerCase() !== targetHost.toLowerCase()) {
        throw new ProviderError(
          'PROBE_UNAVAILABLE',
          `${this.#displayName} adapter does not support decoupled custom SNI (targetSni differs from targetHost)`,
          { providerType: this.type },
        );
      }
    }

    const resolvedIpVersion =
      req.ipVersion === 4 || req.ipVersion === 6
        ? req.ipVersion
        : req.probeSelection.ipVersion;
    const explicitIpVersion =
      resolvedIpVersion === 4 || resolvedIpVersion === 6 ? resolvedIpVersion : undefined;
    const trimmedIdem = req.idempotencyKey.trim();

    let effectiveTargetHost = targetHost;
    let forcedIpv6ProbeCodes: string[] | null = null;

    if (explicitIpVersion === 6 && req.checkType !== 'dns') {
      if (this.#ipv6Mode === 'disabled') {
        throw new ProviderError(
          'PROBE_UNAVAILABLE',
          `${this.#displayName} does not support IPv6 probing (ipv6Mode=disabled)`,
          { providerType: this.type },
        );
      }
      if (this.#ipv6Mode === 'literal_pass_through') {
        const literalIpv6 = this.#resolveIpv6LiteralTarget(req);
        if (!literalIpv6) {
          throw new ProviderError(
            'PROBE_UNAVAILABLE',
            `${this.#displayName} literal_pass_through requires a valid IPv6 literal target or DoH resolvedTargetIp`,
            { providerType: this.type },
          );
        }
        if (req.checkType === 'tls_sni' && this.#endpoints.submitStyle === 'query_per_type') {
          throw new ProviderError(
            'PROBE_UNAVAILABLE',
            `${this.#displayName} SSL check does not support IPv6 literal pass-through`,
            { providerType: this.type },
          );
        }
        forcedIpv6ProbeCodes = this.#resolveIpv6ProbeCodes(
          req.probeSelection,
          this.#endpoints.submitStyle === 'query_per_type',
        );
        effectiveTargetHost = literalIpv6;
      } else if (
        this.#ipv6Mode === 'native_param' &&
        (this.#ipv6SupportedProbeCodes.length > 0 ||
          this.#cachedProbes.some((p) => p.online !== false && p.supportsIpv6 === true))
      ) {
        forcedIpv6ProbeCodes = this.#resolveIpv6ProbeCodes(
          req.probeSelection,
          this.#endpoints.submitStyle === 'query_per_type',
        );
      }
    }

    if (this.#endpoints.submitStyle === 'query_per_type') {
      const apiType = this.#mapper.checkTypeValues[req.checkType];
      if (req.checkType === 'tls_sni' && parseValidIp(effectiveTargetHost) !== null) {
        throw new ProviderError(
          'PROBE_UNAVAILABLE',
          `${this.#displayName} SSL check requires a domain name (IP literals are not supported)`,
          { providerType: this.type },
        );
      }

      let resolvedNodeIds: string[] = [];
      if (req.checkType !== 'tls_sni') {
        resolvedNodeIds =
          forcedIpv6ProbeCodes !== null
            ? forcedIpv6ProbeCodes
            : await this.#resolveNodeIdsForQuerySubmit(ctx, req.probeSelection, req.timeoutMs);
      }

      // Format `node_ids` with literal commas (e.g. `node_ids=1,5,-840`) to match t.bt.cn docs verbatim
      const queryParts: string[] = [];
      if (resolvedNodeIds.length > 0) {
        queryParts.push(`node_ids=${resolvedNodeIds.map(encodeURIComponent).join(',')}`);
      }
      queryParts.push(`host=${encodeURIComponent(effectiveTargetHost)}`);
      if (req.checkType === 'tcping' && req.targetPort !== undefined) {
        queryParts.push(`port=${encodeURIComponent(String(req.targetPort))}`);
      } else if (req.checkType === 'dns') {
        queryParts.push(`record_type=${explicitIpVersion === 6 ? 'AAAA' : 'A'}`);
      }

      const basePath = this.#endpoints.submitTaskPath.includes('{checkType}')
        ? this.#endpoints.submitTaskPath.replaceAll('{checkType}', encodeURIComponent(apiType))
        : this.#endpoints.submitTaskPath;
      const sep = basePath.includes('?') ? '&' : '?';
      const requestPath = `${basePath}${sep}${queryParts.join('&')}`;

      const extraHeaders: Record<string, string> = {};
      // t.bt.cn supports X-Idempotency-Key and X-Request-Id on tcp/ping/dns/http (not ssl)
      if (req.checkType !== 'tls_sni' && this.#supportsIdempotencyKey && trimmedIdem.length > 0) {
        extraHeaders[this.#auth.idempotencyHeader] = trimmedIdem;
      }
      if (req.checkType !== 'tls_sni' && this.#auth.requestIdHeader && ctx.requestId?.trim()) {
        extraHeaders[this.#auth.requestIdHeader] = ctx.requestId.trim();
      }

      const { status, headers, data: raw } = await this.#requestJson<unknown>('POST', requestPath, {
        ctx,
        timeoutMs: req.timeoutMs,
        extraHeaders,
        isSubmit: true,
      });

      const dataObj = this.#unwrapObjectPayload(raw);
      if (!dataObj) {
        throw new ProviderError(
          'PROVIDER_OUTAGE',
          `${this.#displayName} submitCheck returned non-object payload`,
          { httpStatus: status, providerType: this.type },
        );
      }

      const rawTaskId = getIdField(dataObj, this.#mapper.taskIdResponseKeys);
      if (!rawTaskId) {
        throw new ProviderError(
          'PROVIDER_OUTAGE',
          `${this.#displayName} submitCheck response missing task id`,
          { httpStatus: status, providerType: this.type },
        );
      }

      const externalTaskId = this.#endpoints.pollResultPath.includes('{checkType}')
        ? `${apiType}:${rawTaskId}`
        : rawTaskId;
      const estimatedCredits =
        req.checkType === 'tls_sni'
          ? 10
          : (getNumberField(dataObj, this.#mapper.estimatedCreditsKeys) ?? resolvedNodeIds.length);
      const rateLimitRemaining = parseNonNegativeIntHeader(headers, 'X-RateLimit-Remaining');

      return {
        mode: 'async',
        externalTaskId,
        estimatedCredits,
        ...(rateLimitRemaining !== undefined ? { rateLimitRemaining } : {}),
      };
    }

    const effectiveSelection: ProbeSelection =
      forcedIpv6ProbeCodes !== null
        ? { ...req.probeSelection, probeCodes: forcedIpv6ProbeCodes }
        : req.probeSelection;
    const { fields: selectionFields, requestedProbes } = buildProbeSelectionPayload(
      effectiveSelection,
      this.#mapper,
    );

    const payload: Record<string, unknown> = {
      [this.#mapper.checkTypeField]: this.#mapper.checkTypeValues[req.checkType],
      [this.#mapper.targetField]: effectiveTargetHost,
      ...selectionFields,
    };

    if (req.checkType === 'tcping') {
      payload[this.#mapper.portField] = req.targetPort;
    } else if (req.checkType === 'tls_sni') {
      payload[this.#mapper.portField] = req.targetPort ?? 443;
      if (targetSni) {
        payload[this.#mapper.sniField] = targetSni;
      }
    }

    if (explicitIpVersion !== undefined) {
      payload[this.#mapper.ipVersionField] = explicitIpVersion;
    }

    if (typeof req.timeoutMs === 'number' && Number.isFinite(req.timeoutMs) && req.timeoutMs > 0) {
      payload[this.#mapper.timeoutMsField] = Math.trunc(req.timeoutMs);
    }

    const extraHeaders: Record<string, string> = {};
    if (this.#supportsIdempotencyKey && trimmedIdem.length > 0) {
      extraHeaders[this.#auth.idempotencyHeader] = trimmedIdem;
      if (this.#mapper.idempotencyKeyField) {
        payload[this.#mapper.idempotencyKeyField] = trimmedIdem;
      }
    }

    const { status, headers, data: raw } = await this.#requestJson<unknown>(
      'POST',
      this.#endpoints.submitTaskPath,
      {
        ctx,
        body: JSON.stringify(payload),
        timeoutMs: req.timeoutMs,
        extraHeaders,
        isSubmit: true,
      },
    );

    const dataObj = this.#unwrapObjectPayload(raw);
    if (!dataObj) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `${this.#displayName} submitCheck returned non-object payload`,
        { httpStatus: status, providerType: this.type },
      );
    }

    const externalTaskId = getIdField(dataObj, this.#mapper.taskIdResponseKeys);
    if (!externalTaskId) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `${this.#displayName} submitCheck response missing task id`,
        { httpStatus: status, providerType: this.type },
      );
    }

    const estimatedCredits =
      getNumberField(dataObj, this.#mapper.estimatedCreditsKeys) ?? requestedProbes;
    const rateLimitRemaining = parseNonNegativeIntHeader(headers, 'X-RateLimit-Remaining');

    return {
      mode: 'async',
      externalTaskId,
      estimatedCredits,
      ...(rateLimitRemaining !== undefined ? { rateLimitRemaining } : {}),
    };
  }

  async pollResult(ctx: AdapterContext, externalTaskId: string): Promise<PollCheckResult> {
    const trimmedTaskId = externalTaskId.trim();
    if (!trimmedTaskId) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `${this.#displayName} pollResult requires non-empty externalTaskId`,
        { providerType: this.type },
      );
    }

    const { method, path, body, apiCheckType } = this.#buildPollRequest(trimmedTaskId);
    const { status, expired, data: raw } = await this.#requestJson<unknown>(method, path, {
      ctx,
      body,
      isSubmit: false,
      allowExpiredOnNotFound: true,
    });

    if (expired) {
      return { status: 'expired', observations: [] };
    }

    const dataObj = this.#unwrapObjectPayload(raw);
    if (!dataObj) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `${this.#displayName} pollResult returned non-object payload`,
        { httpStatus: status, providerType: this.type },
      );
    }

    const nowMs = ctx.nowMs ?? Date.now();
    const expiredFlag = getBooleanField(dataObj, this.#mapper.expiredFlagKeys);
    const doneFlag = typeof dataObj.done === 'boolean' ? dataObj.done : null;
    const rawStatus = getStringField(dataObj, this.#mapper.statusKeys)?.toLowerCase() ?? null;

    if (
      expiredFlag === true ||
      rawStatus === 'expired' ||
      rawStatus === 'gone' ||
      rawStatus === 'not_found' ||
      rawStatus === 'timeout_expired'
    ) {
      return { status: 'expired', observations: [] };
    }

    if (!rawStatus && doneFlag === null) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `${this.#displayName} pollResult returned payload without recognizable status`,
        { httpStatus: status, providerType: this.type },
      );
    }

    const rawResults = this.#extractArrayField(dataObj, this.#mapper.resultsKeys) ?? [];
    const observations: NormalizedObservation[] = [];
    const seenCodes = new Map<string, number>();
    let hasPendingProbe = false;
    let hasSslResult = apiCheckType === 'ssl';

    for (let i = 0; i < rawResults.length; i += 1) {
      const entry = rawResults[i];
      if (!isPlainObject(entry)) {
        continue;
      }

      if (
        typeof entry.ssl_status === 'string' ||
        (isPlainObject(entry.certificate) && entry.node_id === undefined)
      ) {
        hasSslResult = true;
      }

      const probeStatus = (
        (isPlainObject(entry.result) ? getStringField(entry.result, ['status', 'state']) : null) ??
        getStringField(entry, ['status', 'state'])
      )?.toLowerCase();

      if (
        probeStatus === 'pending' ||
        probeStatus === 'queued' ||
        probeStatus === 'running' ||
        probeStatus === 'in_progress' ||
        probeStatus === 'in-progress' ||
        probeStatus === 'processing'
      ) {
        hasPendingProbe = true;
        continue;
      }

      observations.push(this.#normalizeObservation(entry, i + 1, seenCodes, nowMs));
    }

    const isCompletedStatus =
      doneFlag === true ||
      rawStatus === 'completed' ||
      rawStatus === 'finished' ||
      rawStatus === 'done' ||
      rawStatus === 'success';
    const isPartialStatus =
      rawStatus === 'partial' ||
      rawStatus === 'partial_completed' ||
      rawStatus === 'partially_completed';
    const isInProgressStatus =
      doneFlag === false ||
      rawStatus === 'pending' ||
      rawStatus === 'queued' ||
      rawStatus === 'running' ||
      rawStatus === 'in_progress' ||
      rawStatus === 'in-progress' ||
      rawStatus === 'processing' ||
      rawStatus === 'created';
    const isFailedStatus =
      rawStatus === 'failed' ||
      rawStatus === 'error' ||
      rawStatus === 'cancelled' ||
      rawStatus === 'canceled' ||
      rawStatus === 'aborted';

    const expiresAtMs = this.#extractTimestamp(dataObj, this.#mapper.expiresAtKeys);
    const createdAtMs = this.#extractTimestamp(dataObj, this.#mapper.createdAtKeys);
    if (!isCompletedStatus && !isPartialStatus) {
      if (expiresAtMs !== null && expiresAtMs <= nowMs) {
        return { status: 'expired', observations };
      }
      if (createdAtMs !== null && nowMs - createdAtMs >= this.#resultTtlSec * 1000) {
        return { status: 'expired', observations };
      }
    }

    if (isInProgressStatus) {
      const retryAfter =
        getNumberField(dataObj, this.#mapper.retryAfterKeys) ?? this.#recommendedMinPollSec;
      return {
        status: 'in_progress',
        observations,
        retryAfterSec: Math.max(1, Math.ceil(retryAfter)),
      };
    }

    const actualCreditsFromBody = getNumberField(dataObj, this.#mapper.actualCreditsKeys);
    let computedActualCredits: number;
    if (actualCreditsFromBody !== null && actualCreditsFromBody >= 0) {
      computedActualCredits = actualCreditsFromBody;
    } else if (hasSslResult) {
      computedActualCredits = observations.length > 0 ? 10 : 0;
    } else if (this.#endpoints.submitStyle === 'query_per_type') {
      // Verified on t.bt.cn: only succeeded probes deduct 1 credit; failed probes deduct 0.
      computedActualCredits = observations.filter((o) => o.success).length;
    } else {
      computedActualCredits = observations.filter((o) => o.errorClass !== 'probe_error').length;
    }

    if (isPartialStatus) {
      return {
        status: 'partial',
        observations,
        actualCredits: computedActualCredits,
      };
    }

    if (isCompletedStatus) {
      const expectedProbes = getNumberField(dataObj, this.#mapper.expectedProbesKeys);
      const isIncomplete =
        hasPendingProbe ||
        (expectedProbes !== null &&
          expectedProbes > 0 &&
          observations.length > 0 &&
          observations.length < expectedProbes);
      return {
        status: isIncomplete ? 'partial' : 'completed',
        observations,
        actualCredits: computedActualCredits,
      };
    }

    if (isFailedStatus) {
      return { status: 'failed', observations };
    }

    throw new ProviderError(
      'PROVIDER_OUTAGE',
      `${this.#displayName} pollResult returned unrecognized status: ${rawStatus}`,
      { httpStatus: status, providerType: this.type },
    );
  }

  #buildPollRequest(externalTaskId: string): {
    method: 'GET' | 'POST';
    path: string;
    body?: string;
    apiCheckType?: string;
  } {
    let path = this.#endpoints.pollResultPath;
    let rawTaskId = externalTaskId;
    let apiCheckType: string | undefined;

    if (path.includes('{checkType}')) {
      const prefixMatch = /^(tcp|ping|dns|ssl|http):(.+)$/i.exec(externalTaskId);
      if (prefixMatch) {
        apiCheckType = prefixMatch[1]!.toLowerCase();
        rawTaskId = prefixMatch[2]!.trim();
      } else if (/^ssl-/i.test(externalTaskId)) {
        apiCheckType = 'ssl';
      } else {
        apiCheckType = this.#mapper.checkTypeValues.tcping || 'tcp';
      }
      path = path.replaceAll('{checkType}', encodeURIComponent(apiCheckType));
    }

    const encodedId = encodeURIComponent(rawTaskId);
    if (path.includes('{taskId}')) {
      path = path.replaceAll('{taskId}', encodedId);
    }
    if (this.#endpoints.pollTaskIdQueryParam) {
      const sep = path.includes('?') ? '&' : '?';
      path = `${path}${sep}${encodeURIComponent(this.#endpoints.pollTaskIdQueryParam)}=${encodedId}`;
    }

    if (this.#endpoints.pollResultMethod === 'POST') {
      return {
        method: 'POST',
        path,
        body: JSON.stringify({ [this.#mapper.pollTaskIdField]: rawTaskId }),
        apiCheckType,
      };
    }

    return { method: 'GET', path, apiCheckType };
  }

  #normalizeObservation(
    entry: Record<string, unknown>,
    fallbackIndex: number,
    seenCodes: Map<string, number>,
    defaultObservedAt: number,
  ): NormalizedObservation {
    const nestedProbe = isPlainObject(entry.probe) ? entry.probe : null;
    const nestedResult = isPlainObject(entry.result) ? entry.result : entry;
    const nestedStats = isPlainObject(nestedResult.stats) ? nestedResult.stats : null;

    // Special branch for t.bt.cn SSL scanner summary object (list[0] with ssl_status & certificate)
    if (
      typeof nestedResult.ssl_status === 'string' ||
      (isPlainObject(nestedResult.certificate) &&
        entry.node_id === undefined &&
        entry.probe_code === undefined)
    ) {
      const sslStatus = getStringField(nestedResult, ['ssl_status'])?.toUpperCase() ?? '';
      const success = sslStatus === 'VALID';
      const rawTlsSubject = extractTlsCertSubject(nestedResult);
      const tlsCertSubject = rawTlsSubject ? this.#sanitizeDetail(rawTlsSubject) : null;
      const serverObj = isPlainObject(nestedResult.server) ? nestedResult.server : null;
      const parsedServerIp = serverObj ? parseValidIp(serverObj.resolved_ip) : null;
      const reportObj = isPlainObject(nestedResult.report) ? nestedResult.report : null;
      const scanObj = reportObj && isPlainObject(reportObj.scan) ? reportObj.scan : null;
      const durationMs = scanObj ? parseNonNegMs(scanObj.duration_ms) : null;
      const observedAt =
        this.#extractTimestamp(nestedResult, ['checked_at', 'observed_at', 'timestamp']) ??
        defaultObservedAt;
      const statusLabel = getStringField(nestedResult, ['status_label', 'error', 'message']);
      const sslCode = `${this.#probeCodePrefix}:ssl`;
      const count = (seenCodes.get(sslCode) ?? 0) + 1;
      seenCodes.set(sslCode, count);

      return {
        probeCode: count === 1 ? sslCode : `${sslCode}:${count}`,
        probeGroup: 'other',
        probeLabel: `${this.#displayName} SSL Scanner`,
        ipVersion: parsedServerIp?.version ?? null,
        resolvedIp: parsedServerIp?.ip ?? null,
        connectedIpKnown: parsedServerIp !== null,
        success,
        lossPct: success ? 0 : 100,
        rttMinMs: null,
        rttAvgMs: durationMs,
        rttMaxMs: null,
        ...(tlsCertSubject !== null ? { tlsCertSubject } : {}),
        errorClass: success ? 'none' : 'target_unreachable',
        errorDetail: success
          ? null
          : this.#sanitizeDetail(statusLabel ?? (sslStatus || `${this.#displayName} SSL invalid`)),
        observedAt,
      };
    }

    const country =
      getStringField(entry, ['country', 'country_code', 'countryCode']) ??
      (nestedProbe ? getStringField(nestedProbe, ['country', 'country_code', 'countryCode']) : null);
    const region =
      getStringField(entry, ['region', 'province', 'state', 'area']) ??
      (nestedProbe ? getStringField(nestedProbe, ['region', 'province', 'state', 'area']) : null);
    const city =
      getStringField(entry, ['city']) ?? (nestedProbe ? getStringField(nestedProbe, ['city']) : null);
    const isp =
      getStringField(entry, ['isp', 'isp_name', 'ispName', 'line', 'network']) ??
      (nestedProbe
        ? getStringField(nestedProbe, ['isp', 'isp_name', 'ispName', 'line', 'network'])
        : null);
    const ispCode =
      getIdField(entry, ['isp_code', 'ispCode']) ??
      (nestedProbe ? getIdField(nestedProbe, ['isp_code', 'ispCode']) : null);
    const nodeIdNum =
      getNumberField(entry, ['node_id', 'nodeId', 'id']) ??
      (nestedProbe ? getNumberField(nestedProbe, ['node_id', 'nodeId', 'id']) : null);
    const name =
      getStringField(entry, ['probe_label', 'probeLabel', 'node_name', 'nodeName', 'name', 'label']) ??
      (nestedProbe
        ? getStringField(nestedProbe, ['node_name', 'nodeName', 'name', 'label'])
        : null);
    const asn =
      getNumberField(entry, ['asn']) ?? (nestedProbe ? getNumberField(nestedProbe, ['asn']) : null);

    const probeGroup = classifyCnProbeGroup({
      nodeId: nodeIdNum,
      probeGroup: getStringField(entry, ['probe_group', 'probeGroup']),
      group: getStringField(entry, ['group']),
      country,
      region,
      city,
      isp,
      ispCode,
      asn,
      name,
    });

    const baseCode =
      getIdField(entry, [
        'probe_code',
        'probeCode',
        'node_id',
        'nodeId',
        'probe_id',
        'probeId',
        'id',
      ]) ??
      (nestedProbe ? getIdField(nestedProbe, ['probe_code', 'node_id', 'id']) : null) ??
      `${this.#probeCodePrefix}:${probeGroup}:probe-${fallbackIndex}`;
    const count = (seenCodes.get(baseCode) ?? 0) + 1;
    seenCodes.set(baseCode, count);
    const probeCode = count === 1 ? baseCode : `${baseCode}:${count}`;
    const probeLabel =
      name ?? ([city, isp].filter((p): p is string => Boolean(p)).join(' ') || probeCode);

    const parsedIp =
      extractResolvedIpFromObservation(nestedResult, { includeBareIp: true }) ??
      (nestedResult !== entry
        ? extractResolvedIpFromObservation(entry, { includeBareIp: false })
        : null);
    const resolvedIp = parsedIp?.ip ?? null;
    const connectedIpKnown = resolvedIp !== null;

    const explicitIpVer =
      getNumberField(nestedResult, ['ip_version', 'ipVersion']) ??
      (nestedResult !== entry ? getNumberField(entry, ['ip_version', 'ipVersion']) : null);
    const ipFamily = (
      getStringField(nestedResult, ['ip_family', 'ipFamily']) ??
      (nestedResult !== entry ? getStringField(entry, ['ip_family', 'ipFamily']) : null)
    )?.toLowerCase();
    const ipFamilyVer: 4 | 6 | null =
      ipFamily === 'ipv4' ? 4 : ipFamily === 'ipv6' ? 6 : null;
    const ipVersion: 4 | 6 | null =
      parsedIp?.version ??
      (explicitIpVer === 4 || explicitIpVer === 6 ? explicitIpVer : null) ??
      ipFamilyVer;

    const observedAt =
      this.#extractTimestamp(nestedResult, ['observed_at', 'observedAt', 'timestamp']) ??
      (nestedResult !== entry
        ? this.#extractTimestamp(entry, ['observed_at', 'observedAt', 'timestamp'])
        : null) ??
      defaultObservedAt;

    const probeStatus = (
      getStringField(nestedResult, ['status', 'state']) ??
      (nestedResult !== entry ? getStringField(entry, ['status', 'state']) : null)
    )?.toLowerCase();

    const explicitErrorText =
      getStringField(nestedResult, ['error_detail', 'errorDetail', 'error_msg', 'errorMsg']) ??
      extractErrorObjectText(nestedResult.error) ??
      (nestedResult !== entry
        ? (getStringField(entry, ['error_detail', 'errorDetail', 'error_msg', 'errorMsg']) ??
          extractErrorObjectText(entry.error))
        : null);
    const hasExplicitError =
      explicitErrorText !== null && !/^(?:ok|none|success|null)$/i.test(explicitErrorText);

    const rawErrorText =
      explicitErrorText ??
      getStringField(nestedResult, ['raw_output', 'rawOutput', 'message', 'msg']) ??
      (nestedResult !== entry
        ? getStringField(entry, ['raw_output', 'rawOutput', 'message', 'msg'])
        : null);

    if (
      probeStatus === 'offline' ||
      probeStatus === 'probe_error' ||
      probeStatus === 'node_offline'
    ) {
      return {
        probeCode,
        probeGroup,
        probeLabel,
        ipVersion,
        resolvedIp,
        connectedIpKnown,
        success: false,
        lossPct: 100,
        rttMinMs: null,
        rttAvgMs: null,
        rttMaxMs: null,
        errorClass: 'probe_error',
        errorDetail: this.#sanitizeDetail(rawErrorText ?? `${this.#displayName} probe offline`),
        observedAt,
      };
    }

    const rttMinMs =
      parseNonNegMs(
        nestedResult.rtt_min_ms ??
          nestedResult.rttMinMs ??
          nestedResult.min_ms ??
          nestedResult.min_rtt ??
          nestedStats?.min,
      ) ?? parseUsToMs(nestedResult.min_rtt_us);
    let rttAvgMs =
      parseNonNegMs(
        nestedResult.rtt_avg_ms ??
          nestedResult.rttAvgMs ??
          nestedResult.avg_ms ??
          nestedResult.latency_ms ??
          nestedResult.latency ??
          nestedResult.rtt_ms ??
          nestedResult.rtt ??
          nestedResult.time_ms ??
          nestedResult.cost_ms ??
          nestedResult.response_time ??
          nestedStats?.avg,
      ) ?? parseUsToMs(nestedResult.avg_rtt_us);
    const rttMaxMs =
      parseNonNegMs(
        nestedResult.rtt_max_ms ??
          nestedResult.rttMaxMs ??
          nestedResult.max_ms ??
          nestedResult.max_rtt ??
          nestedStats?.max,
      ) ?? parseUsToMs(nestedResult.max_rtt_us);

    const parsedLossPct = parseLossPct(
      nestedResult.loss_pct ??
        nestedResult.lossPct ??
        nestedResult.loss_percent ??
        nestedResult.packet_loss ??
        nestedResult.loss ??
        nestedStats?.loss,
    );

    const explicitSuccess =
      getBooleanField(nestedResult, ['success', 'ok', 'reachable']) ??
      (nestedResult !== entry ? getBooleanField(entry, ['success', 'ok', 'reachable']) : null);
    const openFlag = getBooleanField(nestedResult, ['open']);
    const rcvCount =
      getNumberField(nestedResult, ['rcv', 'received']) ??
      (nestedStats ? getNumberField(nestedStats, ['rcv', 'received']) : null);
    const rawTlsSubject = extractTlsCertSubject(nestedResult);
    const tlsCertSubject = rawTlsSubject ? this.#sanitizeDetail(rawTlsSubject) : null;
    const hasDnsAnswers =
      (Array.isArray(nestedResult.answers) && nestedResult.answers.length > 0) ||
      (Array.isArray(nestedResult.records) && nestedResult.records.length > 0) ||
      (Array.isArray(nestedResult.ips) && nestedResult.ips.length > 0);

    let success: boolean;
    if (explicitSuccess !== null) {
      success = explicitSuccess;
    } else if (
      probeStatus === 'failed' ||
      probeStatus === 'error' ||
      probeStatus === 'timeout' ||
      probeStatus === 'unreachable' ||
      hasExplicitError
    ) {
      success = false;
    } else if (probeStatus === 'succeeded' || probeStatus === 'success' || probeStatus === 'ok') {
      success = true;
    } else if (openFlag !== null) {
      success = openFlag;
    } else if (rcvCount !== null) {
      success = rcvCount > 0;
    } else if (parsedLossPct !== null) {
      success = parsedLossPct < 100;
    } else {
      success = rttAvgMs !== null || tlsCertSubject !== null || hasDnsAnswers;
    }

    // t.bt.cn TCP (`connect`) and DNS (`total`) timings are in microseconds.
    // Only surface them as RTT when the probe succeeded (avoid reporting 4s timeout waits as RTT).
    if (rttAvgMs === null && success) {
      rttAvgMs = parseUsToMs(nestedResult.connect) ?? parseUsToMs(nestedResult.total);
    }

    let errorClass: ObservationErrorClass = 'none';
    let errorDetail: string | null = null;
    if (!success) {
      const explicitErrClass =
        getStringField(nestedResult, ['error_class', 'errorClass']) ??
        (nestedResult !== entry ? getStringField(entry, ['error_class', 'errorClass']) : null);
      if (
        explicitErrClass === 'target_unreachable' ||
        explicitErrClass === 'probe_error' ||
        explicitErrClass === 'timeout'
      ) {
        errorClass = explicitErrClass;
      } else if (probeStatus === 'timeout') {
        errorClass = 'timeout';
      } else {
        errorClass = classifyFailureDetail(rawErrorText);
      }
      errorDetail = this.#sanitizeDetail(rawErrorText ?? `${this.#displayName} check failed`);
    }

    return {
      probeCode,
      probeGroup,
      probeLabel,
      ipVersion,
      resolvedIp,
      connectedIpKnown,
      success,
      lossPct: parsedLossPct ?? (success ? 0 : 100),
      rttMinMs,
      rttAvgMs,
      rttMaxMs,
      ...(tlsCertSubject !== null ? { tlsCertSubject } : {}),
      errorClass,
      errorDetail,
      observedAt,
    };
  }

  #unwrapObjectPayload(raw: unknown): Record<string, unknown> | null {
    if (!isPlainObject(raw)) {
      return null;
    }
    const dataField = this.#mapper.envelopeDataField;
    if (Object.prototype.hasOwnProperty.call(raw, dataField)) {
      const inner = raw[dataField];
      if (isPlainObject(inner)) {
        return inner;
      }
      if (inner === null || inner === undefined) {
        return raw;
      }
      return null;
    }
    return raw;
  }

  #extractProbeList(raw: unknown): unknown[] | null {
    if (Array.isArray(raw)) {
      return raw;
    }
    if (!isPlainObject(raw)) {
      return null;
    }
    const dataField = this.#mapper.envelopeDataField;
    const inner = Object.prototype.hasOwnProperty.call(raw, dataField) ? raw[dataField] : raw;
    if (Array.isArray(inner)) {
      return inner;
    }
    if (isPlainObject(inner)) {
      return this.#extractArrayField(inner, this.#mapper.probesListKeys);
    }
    return null;
  }

  #extractArrayField(
    obj: Record<string, unknown>,
    keys: ReadonlyArray<string>,
  ): unknown[] | null {
    for (const key of keys) {
      const val = obj[key];
      if (Array.isArray(val)) {
        return val;
      }
    }
    return null;
  }

  #extractTimestamp(obj: Record<string, unknown>, keys: ReadonlyArray<string>): number | null {
    for (const key of keys) {
      const parsed = parseTimestampMs(obj[key]);
      if (parsed !== null) {
        return parsed;
      }
    }
    return null;
  }

  #validateRequestUrl(path: string): URL {
    let baseParsed: URL;
    try {
      baseParsed = assertSafePublicUrl(this.#baseUrl);
    } catch (err) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        this.#redactKey(
          `Blocked unsafe ${this.#displayName} baseUrl: ${err instanceof Error ? err.message : String(err)}`,
        ),
        { providerType: this.type, cause: this.#sanitizeCause(err) },
      );
    }
    if (baseParsed.username || baseParsed.password || baseParsed.search || baseParsed.hash) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `${this.#displayName} baseUrl must not contain embedded credentials, query strings, or fragments`,
        { providerType: this.type },
      );
    }

    const fullUrl = `${this.#baseUrl}${path.startsWith('/') ? path : `/${path}`}`;
    try {
      return assertSafePublicUrl(fullUrl);
    } catch (err) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        this.#redactKey(
          `Blocked unsafe ${this.#displayName} request URL: ${err instanceof Error ? err.message : String(err)}`,
        ),
        { providerType: this.type, cause: this.#sanitizeCause(err) },
      );
    }
  }

  #extractEnvelopeCode(obj: Record<string, unknown>): unknown {
    const primary = obj[this.#mapper.envelopeCodeField];
    if (primary !== undefined && primary !== null) {
      return primary;
    }
    if (obj.error_code !== undefined && obj.error_code !== null) {
      return obj.error_code;
    }
    // Only treat numeric `status` as an envelope status code (never string task status like "completed")
    if (typeof obj.status === 'number') {
      return obj.status;
    }
    if (obj.code !== undefined && obj.code !== null) {
      return obj.code;
    }
    return undefined;
  }

  async #requestJson<T>(
    method: 'GET' | 'POST',
    path: string,
    opts: {
      ctx: AdapterContext;
      body?: string;
      timeoutMs?: number;
      extraHeaders?: Record<string, string>;
      isSubmit: boolean;
      allowExpiredOnNotFound?: boolean;
    },
  ): Promise<{ status: number; headers: Headers; expired: boolean; data: T | null }> {
    if (this.#apiKey === null) {
      throw new ProviderError('PROVIDER_OUTAGE', `${this.#displayName} API key is required`, {
        providerType: this.type,
      });
    }

    const safeLogPath = path.split('?')[0] ?? path;

    if (/[\r\n\0]/.test(this.#apiKey)) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `${this.#displayName} ${method} ${safeLogPath} invalid API key format`,
        { providerType: this.type },
      );
    }

    const validatedUrl = this.#validateRequestUrl(path);
    let requestUrlStr = validatedUrl.toString();
    if (this.#auth.queryParam) {
      // Append queryParam without mutating `validatedUrl.searchParams` when absent so literal
      // commas in `node_ids=1,5,-840` are preserved instead of re-encoded to `%2C`.
      if (validatedUrl.searchParams.has(this.#auth.queryParam)) {
        validatedUrl.searchParams.set(this.#auth.queryParam, this.#apiKey);
        requestUrlStr = validatedUrl.toString();
      } else {
        const hashIdx = requestUrlStr.indexOf('#');
        const withoutHash = hashIdx === -1 ? requestUrlStr : requestUrlStr.slice(0, hashIdx);
        const hashSuffix = hashIdx === -1 ? '' : requestUrlStr.slice(hashIdx);
        const sep = validatedUrl.search ? '&' : '?';
        requestUrlStr = `${withoutHash}${sep}${encodeURIComponent(this.#auth.queryParam)}=${encodeURIComponent(this.#apiKey)}${hashSuffix}`;
      }
    }

    const headers = new Headers({
      Accept: 'application/json',
      'User-Agent': 'NodeCheck/1.0',
    });
    if (opts.body !== undefined) {
      headers.set('Content-Type', 'application/json');
    }
    try {
      if (this.#auth.headerName) {
        headers.set(this.#auth.headerName, `${this.#auth.headerPrefix ?? ''}${this.#apiKey}`);
      }
      if (this.#auth.extraHeaders) {
        for (const [k, v] of Object.entries(this.#auth.extraHeaders)) {
          headers.set(k, v);
        }
      }
      if (opts.extraHeaders) {
        for (const [k, v] of Object.entries(opts.extraHeaders)) {
          headers.set(k, v);
        }
      }
    } catch (err) {
      const detail = this.#redactKey(err instanceof Error ? err.message : String(err));
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `${this.#displayName} ${method} ${safeLogPath} invalid request headers: ${detail}`,
        { providerType: this.type, cause: this.#sanitizeCause(err) },
      );
    }

    const logger = opts.ctx.logger ?? this.#logger;
    const nowMs = opts.ctx.nowMs ?? Date.now();
    const timeoutMs =
      typeof opts.timeoutMs === 'number' && Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0
        ? Math.min(MAX_REQUEST_TIMEOUT_MS, Math.max(10, Math.trunc(opts.timeoutMs)))
        : DEFAULT_REQUEST_TIMEOUT_MS;

    let response: Response;
    let rawBody: string;
    try {
      const fetched = await safeFetchWithRedirects(requestUrlStr, {
        maxBytes: MAX_RESPONSE_BYTES,
        timeoutMs,
        maxRedirects: 0,
        fetchImpl: this.#fetchImpl,
        init: {
          method,
          headers,
          body: opts.body,
          signal: opts.ctx.signal,
        },
      });
      response = fetched.response;
      rawBody = fetched.bodyText;
    } catch (err) {
      const detail = this.#redactKey(err instanceof Error ? err.message : String(err));
      const isBlockedOrRedirect =
        err instanceof SsrfBlockedError || /Exceeded maxRedirects/i.test(detail);
      // For per-probe-credit submit requests, ANY network error, timeout, or abort leaves
      // server-side billing state uncertain and MUST NOT be blindly retried.
      const code =
        opts.isSubmit && !isBlockedOrRedirect ? 'SUBMIT_TIMEOUT_UNCERTAIN' : 'PROVIDER_OUTAGE';
      logger?.warn(`${this.#logPrefix}_request_failed`, {
        method,
        path: safeLogPath,
        code,
        detail,
      });
      throw new ProviderError(
        code,
        `${this.#displayName} ${method} ${safeLogPath} failed: ${detail}`,
        {
          providerType: this.type,
          cause: this.#sanitizeCause(err),
        },
      );
    }

    if (opts.allowExpiredOnNotFound && (response.status === 404 || response.status === 410)) {
      return { status: response.status, headers: response.headers, expired: true, data: null };
    }

    if (response.ok) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawBody);
      } catch (err) {
        throw new ProviderError(
          'PROVIDER_OUTAGE',
          `${this.#displayName} ${safeLogPath} returned invalid JSON`,
          {
            httpStatus: response.status,
            providerType: this.type,
            cause: this.#sanitizeCause(err),
          },
        );
      }

      if (isPlainObject(parsed)) {
        const envelopeCheck = this.#checkBusinessEnvelope(
          parsed,
          response.status,
          response.headers,
          nowMs,
          {
            isSubmit: opts.isSubmit,
            allowExpired: opts.allowExpiredOnNotFound === true,
            method,
            path: safeLogPath,
            logger,
          },
        );
        if (envelopeCheck === 'expired') {
          return { status: response.status, headers: response.headers, expired: true, data: null };
        }
      }

      return { status: response.status, headers: response.headers, expired: false, data: parsed as T };
    }

    const parsedErrObj = this.#tryParseJsonObject(rawBody);
    const bizCode = parsedErrObj ? this.#extractEnvelopeCode(parsedErrObj) : undefined;
    const rawErrMsg =
      (parsedErrObj
        ? getStringField(parsedErrObj, [
            this.#mapper.envelopeMessageField,
            'error',
            'msg',
            'message',
          ])
        : null) ?? rawBody.slice(0, 200);

    this.#handleBusinessError({
      httpStatus: response.status,
      statusText: response.statusText,
      bizCode,
      rawMsg: rawErrMsg,
      headers: response.headers,
      bodyObj: parsedErrObj,
      nowMs,
      isSubmit: opts.isSubmit,
      allowExpired: opts.allowExpiredOnNotFound === true,
      method,
      path: safeLogPath,
      logger,
    });
    return { status: response.status, headers: response.headers, expired: true, data: null };
  }

  #checkBusinessEnvelope(
    parsed: Record<string, unknown>,
    httpStatus: number,
    headers: Headers,
    nowMs: number,
    meta: {
      isSubmit: boolean;
      allowExpired: boolean;
      method: string;
      path: string;
      logger: Logger | undefined;
    },
  ): 'ok' | 'expired' {
    const code = this.#extractEnvelopeCode(parsed);
    const explicitFailureFlag =
      parsed.success === false || parsed.ok === false || parsed.status === false;
    const hasErrorCode =
      code !== undefined && code !== null && !codeMatchesList(code, this.#mapper.successCodes);

    if (!explicitFailureFlag && !hasErrorCode) {
      return 'ok';
    }

    const rawMsg =
      getStringField(parsed, [this.#mapper.envelopeMessageField, 'error', 'msg', 'message']) ?? '';
    return this.#handleBusinessError({
      httpStatus,
      statusText: '',
      bizCode: code,
      rawMsg,
      headers,
      bodyObj: parsed,
      nowMs,
      isSubmit: meta.isSubmit,
      allowExpired: meta.allowExpired,
      method: meta.method,
      path: meta.path,
      logger: meta.logger,
    });
  }

  #handleBusinessError(input: {
    httpStatus: number;
    statusText: string;
    bizCode: unknown;
    rawMsg: string;
    headers: Headers;
    bodyObj: Record<string, unknown> | null;
    nowMs: number;
    isSubmit: boolean;
    allowExpired: boolean;
    method: string;
    path: string;
    logger: Logger | undefined;
  }): 'expired' {
    const {
      httpStatus,
      statusText,
      bizCode,
      rawMsg,
      headers,
      bodyObj,
      nowMs,
      isSubmit,
      allowExpired,
      method,
      path,
      logger,
    } = input;
    const safeMsg = this.#redactKey(rawMsg || statusText);

    if (allowExpired && (httpStatus === 404 || httpStatus === 410)) {
      return 'expired';
    }

    if (
      httpStatus === 402 ||
      codeMatchesList(bizCode, this.#mapper.quotaExhaustedCodes) ||
      QUOTA_EXHAUSTED_MSG_RE.test(rawMsg)
    ) {
      logger?.warn(`${this.#logPrefix}_quota_exhausted`, { method, path, httpStatus });
      throw new ProviderError(
        'PROVIDER_QUOTA_EXHAUSTED',
        `${this.#displayName} quota exhausted (${httpStatus}): ${safeMsg || `code=${String(bizCode ?? 402)}`}`,
        { httpStatus, providerType: this.type },
      );
    }

    if (
      httpStatus === 429 ||
      codeMatchesList(bizCode, this.#mapper.rateLimitedCodes) ||
      RATE_LIMITED_MSG_RE.test(rawMsg)
    ) {
      const retryAfterSec = parseRetryAfterSec(
        headers,
        nowMs,
        bodyObj,
        this.#mapper.retryAfterKeys,
      );
      logger?.warn(`${this.#logPrefix}_rate_limited`, {
        method,
        path,
        httpStatus,
        retryAfterSec,
      });
      throw new ProviderError(
        'PROVIDER_RATE_LIMITED',
        `${this.#displayName} rate limited (${httpStatus}): ${safeMsg || 'Too Many Requests'}`,
        { httpStatus, retryAfterSec, providerType: this.type },
      );
    }

    if (
      httpStatus === 401 ||
      httpStatus === 403 ||
      codeMatchesList(bizCode, [401, 403, 2001, 'UNAUTHORIZED', 'FORBIDDEN', 'IP_NOT_ALLOWED']) ||
      AUTH_OR_WHITELIST_MSG_RE.test(rawMsg)
    ) {
      logger?.warn(`${this.#logPrefix}_auth_or_access_error`, { method, path, httpStatus });
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `${this.#displayName} auth/access error (${httpStatus}): ${safeMsg || `code=${String(bizCode ?? httpStatus)}`}`,
        { httpStatus, providerType: this.type },
      );
    }

    if (
      allowExpired &&
      httpStatus < 500 &&
      (codeMatchesList(bizCode, this.#mapper.expiredTaskCodes) || EXPIRED_MSG_RE.test(rawMsg))
    ) {
      return 'expired';
    }

    if (
      httpStatus < 500 &&
      (codeMatchesList(bizCode, this.#mapper.probeUnavailableCodes) ||
        PROBE_UNAVAILABLE_MSG_RE.test(rawMsg))
    ) {
      throw new ProviderError(
        'PROBE_UNAVAILABLE',
        `${this.#displayName} unavailable (${httpStatus}): ${safeMsg || `code=${String(bizCode ?? httpStatus)}`}`,
        { httpStatus, providerType: this.type },
      );
    }

    if (
      isSubmit &&
      httpStatus < 500 &&
      (codeMatchesList(bizCode, this.#mapper.targetErrorCodes) || TARGET_ERROR_MSG_RE.test(rawMsg))
    ) {
      throw new ProviderError(
        'TARGET_UNREACHABLE',
        `${this.#displayName} rejected target (${httpStatus}): ${safeMsg || `code=${String(bizCode ?? httpStatus)}`}`,
        { httpStatus, providerType: this.type },
      );
    }

    if (isSubmit && (httpStatus === 400 || httpStatus === 422)) {
      throw new ProviderError(
        'PROBE_UNAVAILABLE',
        `${this.#displayName} rejected request (${httpStatus}): ${safeMsg || statusText}`,
        { httpStatus, providerType: this.type },
      );
    }

    logger?.warn(`${this.#logPrefix}_upstream_error`, { method, path, httpStatus });
    throw new ProviderError(
      'PROVIDER_OUTAGE',
      `${this.#displayName} API error (${httpStatus}${bizCode !== undefined ? `/${String(bizCode)}` : ''}): ${safeMsg || 'upstream business error'}`,
      { httpStatus, providerType: this.type },
    );
  }

  #tryParseJsonObject(rawBody: string): Record<string, unknown> | null {
    if (!rawBody || !rawBody.trim().startsWith('{')) {
      return null;
    }
    try {
      const parsed: unknown = JSON.parse(rawBody);
      return isPlainObject(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  #redactKey(input: string): string {
    let out = String(redactSensitive(input));
    for (const needle of this.#secretNeedles) {
      if (needle.length > 0 && out.includes(needle)) {
        out = out.replaceAll(needle, REDACTED);
      }
    }
    return out;
  }

  #sanitizeDetail(raw: string | undefined | null): string | null {
    if (!raw) {
      return null;
    }
    const text = this.#redactKey(raw).trim();
    if (!text) {
      return null;
    }
    return text.length > MAX_ERROR_DETAIL_LEN ? `${text.slice(0, MAX_ERROR_DETAIL_LEN)}...` : text;
  }

  #sanitizeValue(value: unknown): unknown {
    const safe = redactSensitive(value);
    if (this.#secretNeedles.length > 0) {
      return stripLiteralSecrets(safe, this.#secretNeedles);
    }
    return safe;
  }

  #sanitizeCause(err: unknown): unknown {
    return this.#sanitizeValue(err);
  }
}
