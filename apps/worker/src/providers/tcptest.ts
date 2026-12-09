import {
  AsyncCreditProviderAdapter,
  DEFAULT_ASYNC_CREDIT_AUTH,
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

export const DEFAULT_TCPTEST_BASE_URL = 'https://tcptest.cn/api/open/v1';
export const TCPTEST_RESULT_TTL_SEC = DEFAULT_ASYNC_CREDIT_RESULT_TTL_SEC;
export const TCPTEST_RECOMMENDED_MIN_POLL_SEC = DEFAULT_ASYNC_CREDIT_MIN_POLL_SEC;

export type TcpTestAuthConfig = AsyncCreditAuthConfig;
export type TcpTestEndpointConfig = AsyncCreditEndpointConfig;
export type TcpTestFieldMapper = AsyncCreditFieldMapper;
export type TcpTestAdapterOptions = AsyncCreditAdapterOptions;
export type TcpTestGroupInput = CnProbeGroupInput;

export const DEFAULT_TCPTEST_AUTH: Readonly<TcpTestAuthConfig> = {
  ...DEFAULT_ASYNC_CREDIT_AUTH,
};

export const DEFAULT_TCPTEST_ENDPOINTS: Readonly<TcpTestEndpointConfig> = {
  ...DEFAULT_ASYNC_CREDIT_ENDPOINTS,
};

export const DEFAULT_TCPTEST_FIELD_MAPPER: Readonly<TcpTestFieldMapper> = {
  ...DEFAULT_ASYNC_CREDIT_FIELD_MAPPER,
  checkTypeValues: {
    tcping: 'tcping',
    icmp_ping: 'ping',
    dns: 'dns',
    tls_sni: 'tls',
  },
  probeGroupValues: {
    ...DEFAULT_ASYNC_CREDIT_FIELD_MAPPER.probeGroupValues,
  },
};

const TCPTEST_SPEC: AsyncCreditProviderSpec<'tcptest'> = {
  type: 'tcptest',
  displayName: 'TCPTest',
  logPrefix: 'tcptest',
  probeCodePrefix: 'tcpt',
  defaultBaseUrl: DEFAULT_TCPTEST_BASE_URL,
  defaultReturnsConnectedIp: true,
  allowSameHostTlsWhenCustomSniDisabled: false,
  defaultResultTtlSec: TCPTEST_RESULT_TTL_SEC,
  defaultRecommendedMinPollSec: TCPTEST_RECOMMENDED_MIN_POLL_SEC,
  defaultAuth: DEFAULT_TCPTEST_AUTH,
  defaultEndpoints: DEFAULT_TCPTEST_ENDPOINTS,
  defaultFieldMapper: DEFAULT_TCPTEST_FIELD_MAPPER,
};

export function classifyTcpTestProbeGroup(probe: TcpTestGroupInput): ProbeGroup {
  return classifyCnProbeGroup(probe);
}

export class TcpTestAdapter extends AsyncCreditProviderAdapter<'tcptest'> {
  constructor(options: TcpTestAdapterOptions = {}) {
    super(TCPTEST_SPEC, options);
  }
}
