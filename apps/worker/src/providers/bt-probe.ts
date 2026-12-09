import {
  AsyncCreditProviderAdapter,
  DEFAULT_ASYNC_CREDIT_ENDPOINTS,
  DEFAULT_ASYNC_CREDIT_FIELD_MAPPER,
  DEFAULT_ASYNC_CREDIT_MIN_POLL_SEC,
  DEFAULT_ASYNC_CREDIT_RESULT_TTL_SEC,
  classifyCnProbeGroup,
  type AsyncCreditAdapterOptions,
  type AsyncCreditAuthConfig,
  type AsyncCreditEndpointConfig,
  type AsyncCreditFieldMapper,
  type AsyncCreditProviderSpec,
  type CnProbeGroupInput,
} from './async-credit-adapter';
import type { ProbeGroup } from './types';

export const DEFAULT_BT_PROBE_BASE_URL = 'https://t.bt.cn/api/v1/open-api';
export const BT_PROBE_RESULT_TTL_SEC = DEFAULT_ASYNC_CREDIT_RESULT_TTL_SEC;
export const BT_PROBE_RECOMMENDED_MIN_POLL_SEC = DEFAULT_ASYNC_CREDIT_MIN_POLL_SEC;

export type BtProbeAuthConfig = AsyncCreditAuthConfig;
export type BtProbeEndpointConfig = AsyncCreditEndpointConfig;
export type BtProbeFieldMapper = AsyncCreditFieldMapper;
export type BtProbeAdapterOptions = AsyncCreditAdapterOptions;
export type BtProbeGroupInput = CnProbeGroupInput;

export const DEFAULT_BT_PROBE_AUTH: Readonly<BtProbeAuthConfig> = {
  queryParam: 'key',
  idempotencyHeader: 'X-Idempotency-Key',
  requestIdHeader: 'X-Request-Id',
};

export const DEFAULT_BT_PROBE_ENDPOINTS: Readonly<BtProbeEndpointConfig> = {
  ...DEFAULT_ASYNC_CREDIT_ENDPOINTS,
  listProbesPath: '/nodes',
  listProbesExtraPaths: ['/nodes?area=city', '/nodes?area=oversea'],
  listProbesMethod: 'GET',
  getQuotaPath: '/balance',
  getQuotaMethod: 'GET',
  submitTaskPath: '/tasks/{checkType}',
  submitStyle: 'query_per_type',
  pollResultPath: '/tasks/{checkType}/{taskId}',
  pollResultMethod: 'GET',
};

export const DEFAULT_BT_PROBE_FIELD_MAPPER: Readonly<BtProbeFieldMapper> = {
  ...DEFAULT_ASYNC_CREDIT_FIELD_MAPPER,
  checkTypeValues: {
    tcping: 'tcp',
    icmp_ping: 'ping',
    dns: 'dns',
    tls_sni: 'ssl',
  },
  probeGroupValues: {
    ...DEFAULT_ASYNC_CREDIT_FIELD_MAPPER.probeGroupValues,
  },
  envelopeCodeField: 'error_code',
  envelopeMessageField: 'error',
  quotaExhaustedCodes: [
    402,
    10002,
    40002,
    'QUOTA_EXHAUSTED',
    'INSUFFICIENT_QUOTA',
    'INSUFFICIENT_CREDITS',
  ],
  expiredTaskCodes: [404, 410, 4041, 10404, 40410, 'TASK_EXPIRED', 'EXPIRED', 'NOT_FOUND'],
  probeUnavailableCodes: [1002, 40003, 'NO_PROBES', 'PROBE_UNAVAILABLE'],
};

const BT_PROBE_SPEC: AsyncCreditProviderSpec<'bt_probe'> = {
  type: 'bt_probe',
  displayName: 'BT Probe',
  logPrefix: 'bt_probe',
  probeCodePrefix: 'bt',
  defaultBaseUrl: DEFAULT_BT_PROBE_BASE_URL,
  defaultReturnsConnectedIp: true,
  defaultSupportsIdempotencyKey: true,
  allowSameHostTlsWhenCustomSniDisabled: true,
  defaultResultTtlSec: BT_PROBE_RESULT_TTL_SEC,
  defaultRecommendedMinPollSec: BT_PROBE_RECOMMENDED_MIN_POLL_SEC,
  defaultAuth: DEFAULT_BT_PROBE_AUTH,
  defaultEndpoints: DEFAULT_BT_PROBE_ENDPOINTS,
  defaultFieldMapper: DEFAULT_BT_PROBE_FIELD_MAPPER,
};

export function classifyBtProbeGroup(probe: BtProbeGroupInput): ProbeGroup {
  return classifyCnProbeGroup(probe);
}

/**
 * Normalizes bare official `https://t.bt.cn` (or `https://t.bt.cn/api/v1`) base URLs
 * entered by users from the Baota API console banner into `https://t.bt.cn/api/v1/open-api`.
 */
export function normalizeBtProbeBaseUrl(rawBaseUrl: string | undefined): string | undefined {
  if (typeof rawBaseUrl !== 'string') {
    return undefined;
  }
  const trimmed = rawBaseUrl.trim().replace(/\/+$/, '');
  if (!trimmed) {
    return undefined;
  }
  try {
    const parsed = new URL(trimmed);
    const normPath = parsed.pathname.replace(/\/+$/, '').toLowerCase();
    if (
      parsed.hostname.toLowerCase() === 't.bt.cn' &&
      !parsed.search &&
      !parsed.hash &&
      (normPath === '' ||
        normPath === '/api' ||
        normPath === '/api/v1' ||
        normPath === '/open-api' ||
        normPath === '/api/open-api' ||
        normPath === '/api/v1/open-api')
    ) {
      return DEFAULT_BT_PROBE_BASE_URL;
    }
  } catch {
    // Keep invalid URL untouched so downstream SSRF/URL validation rejects it clearly.
  }
  return trimmed;
}

export class BtProbeAdapter extends AsyncCreditProviderAdapter<'bt_probe'> {
  constructor(options: BtProbeAdapterOptions = {}) {
    super(BT_PROBE_SPEC, {
      ...options,
      baseUrl: normalizeBtProbeBaseUrl(options.baseUrl),
    });
  }
}
