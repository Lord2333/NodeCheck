import { NormalizedObservationSchema } from '@nodecheck/shared';
import { env } from 'cloudflare:workers';
import { describe, expect, it } from 'vitest';
import { createDb } from '../src/db/client';
import { probeCatalogCache, providerAccounts } from '../src/db/schema';
import {
  BT_PROBE_RECOMMENDED_MIN_POLL_SEC,
  BT_PROBE_RESULT_TTL_SEC,
  BtProbeAdapter,
  classifyBtProbeGroup,
  DEFAULT_BT_PROBE_BASE_URL,
} from '../src/providers/bt-probe';
import {
  getProviderAdapter,
  hasProviderFactory,
  providerAccountCredentialsAad,
} from '../src/providers/registry';
import { isProviderError, ProviderError } from '../src/providers/types';
import { encryptSecret } from '../src/security/crypto';
import type { Logger } from '../src/security/redact';
import { applyInitialMigration } from './helpers/migrate';

function makeCollectingLogger() {
  const entries: Array<{ level: string; message: string; meta: unknown }> = [];
  const logger: Logger = {
    debug(message, meta) {
      entries.push({ level: 'debug', message, meta });
    },
    info(message, meta) {
      entries.push({ level: 'info', message, meta });
    },
    warn(message, meta) {
      entries.push({ level: 'warn', message, meta });
    },
    error(message, meta) {
      entries.push({ level: 'error', message, meta });
    },
  };
  return { logger, entries };
}

describe('classifyBtProbeGroup', () => {
  it('maps China Telecom, Unicom, Mobile, overseas, and other probes accurately', () => {
    // China Telecom
    expect(classifyBtProbeGroup({ isp: '电信' })).toBe('cn_ct');
    expect(classifyBtProbeGroup({ country: 'CN', isp: '中国电信' })).toBe('cn_ct');
    expect(classifyBtProbeGroup({ isp: 'CT' })).toBe('cn_ct');
    expect(classifyBtProbeGroup({ probeGroup: 'cn_ct' })).toBe('cn_ct');
    expect(classifyBtProbeGroup({ country: 'CN', asn: 4134 })).toBe('cn_ct');
    expect(classifyBtProbeGroup({ name: '上海电信-1' })).toBe('cn_ct');

    // China Unicom
    expect(classifyBtProbeGroup({ isp: '联通' })).toBe('cn_cu');
    expect(classifyBtProbeGroup({ country: 'CN', isp: '中国联通' })).toBe('cn_cu');
    expect(classifyBtProbeGroup({ isp: 'CU' })).toBe('cn_cu');
    expect(classifyBtProbeGroup({ probeGroup: 'cn_cu' })).toBe('cn_cu');
    expect(classifyBtProbeGroup({ country: 'CN', asn: 4837 })).toBe('cn_cu');
    expect(classifyBtProbeGroup({ name: '北京联通-2' })).toBe('cn_cu');

    // China Mobile
    expect(classifyBtProbeGroup({ isp: '移动' })).toBe('cn_cm');
    expect(classifyBtProbeGroup({ country: 'CN', isp: '中国移动' })).toBe('cn_cm');
    expect(classifyBtProbeGroup({ isp: 'CM' })).toBe('cn_cm');
    expect(classifyBtProbeGroup({ probeGroup: 'cn_cm' })).toBe('cn_cm');
    expect(classifyBtProbeGroup({ country: 'CN', asn: 9808 })).toBe('cn_cm');
    expect(classifyBtProbeGroup({ name: '广州移动-3' })).toBe('cn_cm');

    // Overseas (including non-CN countries, 海外 label, and HK/TW/MO outside mainland)
    expect(classifyBtProbeGroup({ isp: '海外' })).toBe('overseas');
    expect(classifyBtProbeGroup({ probeGroup: 'overseas' })).toBe('overseas');
    expect(classifyBtProbeGroup({ country: 'US', isp: 'DigitalOcean' })).toBe('overseas');
    expect(classifyBtProbeGroup({ country: 'JP', name: '日本东京' })).toBe('overseas');
    expect(classifyBtProbeGroup({ country: 'HK', isp: 'China Telecom' })).toBe('overseas');
    expect(classifyBtProbeGroup({ country: '中国', region: '香港', isp: '电信' })).toBe('overseas');
    expect(classifyBtProbeGroup({ region: '海外', name: '新加坡节点' })).toBe('overseas');

    // Mainland non-3-ISP -> other
    expect(classifyBtProbeGroup({ country: 'CN', isp: '教育网' })).toBe('other');
    expect(classifyBtProbeGroup({ country: 'CN', name: '北京BGP多线' })).toBe('other');
  });
});

const SAMPLE_CACHED_PROBES = [
  { probeCode: '1', probeGroup: 'cn_ct' as const, online: true },
  { probeCode: '2', probeGroup: 'cn_cm' as const, online: true },
  { probeCode: '3', probeGroup: 'cn_cu' as const, online: true },
  { probeCode: '-840', probeGroup: 'overseas' as const, online: true },
];

describe('BtProbeAdapter', () => {
  it('exposes expected default capabilities and configurable supportsIdempotencyKey', async () => {
    const defaultAdapter = new BtProbeAdapter({ apiKey: 'bt_key' });
    expect(defaultAdapter.type).toBe('bt_probe');
    expect(defaultAdapter.getCapabilities()).toEqual({
      supportsTcpPing: true,
      supportsIcmpPing: true,
      supportsDns: true,
      supportsCustomSniTls: false,
      supportsIpv6: false,
      returnsConnectedIp: true,
      supportsIdempotencyKey: true,
      billingModel: 'per_probe_credit',
      resultTtlSec: BT_PROBE_RESULT_TTL_SEC,
      recommendedMinPollSec: BT_PROBE_RECOMMENDED_MIN_POLL_SEC,
    });
    expect(defaultAdapter.getCapabilities()).toMatchObject({
      billingModel: 'per_probe_credit',
      resultTtlSec: 1800,
      recommendedMinPollSec: 10,
      returnsConnectedIp: true,
      supportsIdempotencyKey: true,
    });

    // Default uses ?key= query auth and sends X-Idempotency-Key on tcp/ping/dns
    let capturedDefaultUrl: URL | undefined;
    let capturedDefaultHeaders: Headers | undefined;
    const defaultFetchAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      cachedProbes: SAMPLE_CACHED_PROBES,
      fetchImpl: async (input, init) => {
        capturedDefaultUrl = new URL(String(input));
        capturedDefaultHeaders = new Headers(init?.headers);
        return new Response(
          JSON.stringify({ error_code: 0, error: '', data: { id: 'bt_t0', max_node: 1 } }),
          { status: 200 },
        );
      },
    });
    await defaultFetchAdapter.submitCheck(
      { signal: AbortSignal.timeout(5000) },
      {
        idempotencyKey: 'idem_default',
        checkType: 'tcping',
        targetHost: '203.0.113.10',
        targetPort: 443,
        probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );
    expect(capturedDefaultUrl?.searchParams.get('key')).toBe('bt_key');
    expect(capturedDefaultHeaders?.get('X-Idempotency-Key')).toBe('idem_default');
    expect(capturedDefaultHeaders?.get('Authorization')).toBeNull();

    // Configurable supportsIdempotencyKey: false omits X-Idempotency-Key
    let capturedNoIdemHeaders: Headers | undefined;
    const noIdemAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      supportsIdempotencyKey: false,
      cachedProbes: SAMPLE_CACHED_PROBES,
      fetchImpl: async (_input, init) => {
        capturedNoIdemHeaders = new Headers(init?.headers);
        return new Response(
          JSON.stringify({ error_code: 0, error: '', data: { id: 'bt_t1', max_node: 1 } }),
          { status: 200 },
        );
      },
    });
    expect(noIdemAdapter.getCapabilities().supportsIdempotencyKey).toBe(false);
    await noIdemAdapter.submitCheck(
      { signal: AbortSignal.timeout(5000) },
      {
        idempotencyKey: 'idem_disabled_123',
        checkType: 'tcping',
        targetHost: '203.0.113.10',
        targetPort: 443,
        probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );
    expect(capturedNoIdemHeaders?.get('X-Idempotency-Key')).toBeNull();
  });

  it('throws SUBMIT_TIMEOUT_UNCERTAIN on AbortError during submitCheck without retrying', async () => {
    let calls = 0;
    const adapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      cachedProbes: SAMPLE_CACHED_PROBES,
      fetchImpl: async () => {
        calls += 1;
        throw new DOMException('timeout', 'AbortError');
      },
    });

    await expect(
      adapter.submitCheck(
        { signal: AbortSignal.timeout(100) },
        {
          idempotencyKey: 'idem_1',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm'], limitPerGroup: 1 },
          timeoutMs: 100,
        },
      ),
    ).rejects.toMatchObject({
      code: 'SUBMIT_TIMEOUT_UNCERTAIN',
      providerType: 'bt_probe',
    });

    expect(calls).toBe(1);
  });

  it('throws SUBMIT_TIMEOUT_UNCERTAIN on network interruption during fetch in submitCheck', async () => {
    let calls = 0;
    const adapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      cachedProbes: SAMPLE_CACHED_PROBES,
      fetchImpl: async () => {
        calls += 1;
        throw new TypeError('network connection lost');
      },
    });

    await expect(
      adapter.submitCheck(
        { signal: AbortSignal.timeout(5000) },
        {
          idempotencyKey: 'idem_net_err',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({
      code: 'SUBMIT_TIMEOUT_UNCERTAIN',
      providerType: 'bt_probe',
    });

    expect(calls).toBe(1);
  });

  it('throws SUBMIT_TIMEOUT_UNCERTAIN when timeout/abort occurs while reading submitCheck response body', async () => {
    const adapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      cachedProbes: SAMPLE_CACHED_PROBES,
      fetchImpl: async () => {
        // Response headers arrive immediately (200 OK), but body never finishes
        const hangingStream = new ReadableStream<Uint8Array>({
          start() {
            // intentionally never closes
          },
        });
        return new Response(hangingStream, {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      },
    });

    await expect(
      adapter.submitCheck(
        {},
        {
          idempotencyKey: 'idem_body_timeout',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 40,
        },
      ),
    ).rejects.toMatchObject({
      code: 'SUBMIT_TIMEOUT_UNCERTAIN',
      providerType: 'bt_probe',
    });
  });

  it('throws SUBMIT_TIMEOUT_UNCERTAIN when response body stream errors mid-read during submitCheck', async () => {
    const adapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      cachedProbes: SAMPLE_CACHED_PROBES,
      fetchImpl: async () => {
        const brokenStream = new ReadableStream<Uint8Array>({
          pull(controller) {
            controller.error(new TypeError('stream reset by peer'));
          },
        });
        return new Response(brokenStream, {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      },
    });

    await expect(
      adapter.submitCheck(
        { signal: AbortSignal.timeout(5000) },
        {
          idempotencyKey: 'idem_body_reset',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({
      code: 'SUBMIT_TIMEOUT_UNCERTAIN',
      providerType: 'bt_probe',
    });
  });

  it('throws PROVIDER_OUTAGE (not SUBMIT_TIMEOUT_UNCERTAIN) when pollResult aborts', async () => {
    const adapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () => {
        throw new DOMException('poll aborted', 'AbortError');
      },
    });

    await expect(
      adapter.pollResult({ signal: AbortSignal.timeout(100) }, 'bt_task_1'),
    ).rejects.toMatchObject({
      code: 'PROVIDER_OUTAGE',
      providerType: 'bt_probe',
    });
  });

  it('maps HTTP 402 and quota-insufficient business codes/messages to PROVIDER_QUOTA_EXHAUSTED', async () => {
    const http402Adapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(JSON.stringify({ code: 402, msg: 'quota insufficient' }), { status: 402 }),
    });

    await expect(
      http402Adapter.submitCheck(
        { signal: AbortSignal.timeout(5000) },
        {
          idempotencyKey: 'idem_2',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({
      code: 'PROVIDER_QUOTA_EXHAUSTED',
      httpStatus: 402,
      providerType: 'bt_probe',
    });

    const bizCodeAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(JSON.stringify({ code: 10002, msg: '拨测额度不足，请充值' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    });

    await expect(
      bizCodeAdapter.submitCheck(
        { signal: AbortSignal.timeout(5000) },
        {
          idempotencyKey: 'idem_3',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({
      code: 'PROVIDER_QUOTA_EXHAUSTED',
      providerType: 'bt_probe',
    });

    const bizMsgAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(JSON.stringify({ code: 99999, msg: 'insufficient credits remaining' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    });

    await expect(
      bizMsgAdapter.submitCheck(
        { signal: AbortSignal.timeout(5000) },
        {
          idempotencyKey: 'idem_4',
          checkType: 'icmp_ping',
          targetHost: '203.0.113.10',
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({
      code: 'PROVIDER_QUOTA_EXHAUSTED',
      providerType: 'bt_probe',
    });
  });

  it('maps HTTP 429 with Retry-After and business rate-limit code to PROVIDER_RATE_LIMITED', async () => {
    const numericRetryAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(JSON.stringify({ code: 429, msg: 'Too Many Requests' }), {
          status: 429,
          headers: { 'Retry-After': '37' },
        }),
    });

    await expect(
      numericRetryAdapter.submitCheck(
        { signal: AbortSignal.timeout(5000) },
        {
          idempotencyKey: 'idem_rl_1',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({
      code: 'PROVIDER_RATE_LIMITED',
      httpStatus: 429,
      retryAfterSec: 37,
      providerType: 'bt_probe',
    });

    const nowMs = Date.UTC(2026, 11, 7, 10, 0, 0);
    const futureDate = new Date(nowMs + 25_000).toUTCString();
    const dateRetryAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response('rate limited', {
          status: 429,
          headers: { 'Retry-After': futureDate },
        }),
    });

    await expect(
      dateRetryAdapter.pollResult({ nowMs }, 'bt_task_rl'),
    ).rejects.toMatchObject({
      code: 'PROVIDER_RATE_LIMITED',
      httpStatus: 429,
      retryAfterSec: 25,
      providerType: 'bt_probe',
    });

    const bizRlAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({ code: 429, msg: '请求过于频繁', retry_after: 18 }),
          { status: 200 },
        ),
    });

    await expect(
      bizRlAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'idem_rl_2',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({
      code: 'PROVIDER_RATE_LIMITED',
      retryAfterSec: 18,
      providerType: 'bt_probe',
    });
  });

  it('submits TCP, ICMP, DNS, and SSL tasks and supports configurable endpoint/field mapper overrides', async () => {
    const requests: Array<{ url: URL; method: string; headers: Headers; body: unknown }> = [];
    const adapter = new BtProbeAdapter({
      apiKey: 'bt_secret_key',
      cachedProbes: SAMPLE_CACHED_PROBES,
      fetchImpl: async (input, init) => {
        const body = init?.body ? JSON.parse(String(init.body)) : undefined;
        requests.push({
          url: new URL(String(input)),
          method: init?.method ?? 'GET',
          headers: new Headers(init?.headers),
          body,
        });
        return new Response(
          JSON.stringify({
            error_code: 0,
            error: '',
            data: { id: `bt_task_${requests.length}`, max_node: 3 },
          }),
          {
            status: 200,
            headers: { 'X-RateLimit-Remaining': '99' },
          },
        );
      },
    });

    const tcpRes = await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'k_tcp',
        checkType: 'tcping',
        targetHost: 'node.example.com',
        targetPort: 443,
        ipVersion: 4,
        probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );
    expect(tcpRes).toEqual({
      mode: 'async',
      externalTaskId: 'tcp:bt_task_1',
      estimatedCredits: 3,
      rateLimitRemaining: 99,
    });
    expect(`${requests[0]?.url.origin}${requests[0]?.url.pathname}`).toBe(
      `${DEFAULT_BT_PROBE_BASE_URL}/tasks/tcp`,
    );
    expect(requests[0]?.url.searchParams.get('host')).toBe('node.example.com');
    expect(requests[0]?.url.searchParams.get('port')).toBe('443');
    expect(requests[0]?.url.searchParams.get('node_ids')).toBe('1,3,2');
    expect(requests[0]?.url.searchParams.get('key')).toBe('bt_secret_key');
    expect(requests[0]?.body).toBeUndefined();

    await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'k_icmp',
        checkType: 'icmp_ping',
        targetHost: '203.0.113.10',
        probeSelection: { probeCodes: ['bt_sh_ct_1', 'bt_bj_cu_2'] },
        timeoutMs: 4000,
      },
    );
    expect(requests[1]?.url.pathname).toBe('/api/v1/open-api/tasks/ping');
    expect(requests[1]?.url.searchParams.get('host')).toBe('203.0.113.10');
    expect(requests[1]?.url.searchParams.get('node_ids')).toBe('bt_sh_ct_1,bt_bj_cu_2');

    await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'k_dns',
        checkType: 'dns',
        targetHost: 'dns.example.com',
        probeSelection: { groups: ['cn_ct'], limitPerGroup: 2 },
        timeoutMs: 3000,
      },
    );
    expect(requests[2]?.url.pathname).toBe('/api/v1/open-api/tasks/dns');
    expect(requests[2]?.url.searchParams.get('host')).toBe('dns.example.com');
    expect(requests[2]?.url.searchParams.get('record_type')).toBe('A');
    expect(requests[2]?.url.searchParams.get('node_ids')).toBe('1');

    // Same-host domain SSL check works by default (costs 10 credits, no node_ids)
    const sslRes = await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'k_ssl',
        checkType: 'tls_sni',
        targetHost: 'tls.example.com',
        targetPort: 443,
        targetSni: 'tls.example.com',
        probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );
    expect(sslRes.externalTaskId).toBe('ssl:bt_task_4');
    expect(sslRes.estimatedCredits).toBe(10);
    expect(requests[3]?.url.pathname).toBe('/api/v1/open-api/tasks/ssl');
    expect(requests[3]?.url.searchParams.get('host')).toBe('tls.example.com');
    expect(requests[3]?.url.searchParams.get('node_ids')).toBeNull();

    // Decoupled custom SNI is rejected when supportsCustomSniTls is false
    await expect(
      adapter.submitCheck(
        {},
        {
          idempotencyKey: 'k_ssl_decoupled',
          checkType: 'tls_sni',
          targetHost: '203.0.113.10',
          targetPort: 443,
          targetSni: 'custom-sni.example.com',
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({
      code: 'PROBE_UNAVAILABLE',
      providerType: 'bt_probe',
    });

    // Custom endpoint, auth header, and field mapper overrides
    let customUrl = '';
    let customHeader: string | null = null;
    let customBody: Record<string, unknown> | undefined;
    const customAdapter = new BtProbeAdapter({
      apiKey: 'bt_custom_raw_key',
      baseUrl: 'https://custom.bt.example/api/v2/',
      supportsIdempotencyKey: true,
      supportsCustomSniTls: true,
      auth: {
        headerName: 'X-BT-Token',
        headerPrefix: '',
        idempotencyHeader: 'X-Req-Idempotency',
      },
      endpoints: {
        submitTaskPath: '/check/create',
        pollResultPath: '/check/detail',
        pollResultMethod: 'POST',
      },
      mapper: {
        checkTypeField: 'check_kind',
        targetField: 'host',
        probeGroupsField: 'lines',
        checkTypeValues: {
          tcping: 'tcping_v2',
          icmp_ping: 'icmp_v2',
          dns: 'dns_v2',
          tls_sni: 'ssl_v2',
        },
        taskIdResponseKeys: ['job_id'],
      },
      fetchImpl: async (input, init) => {
        customUrl = String(input);
        const h = new Headers(init?.headers);
        customHeader = h.get('X-BT-Token');
        expect(h.get('X-Req-Idempotency')).toBe('idem_custom');
        customBody = JSON.parse(String(init?.body));
        return new Response(
          JSON.stringify({ code: 0, data: { job_id: 'job_999', cost: 2 } }),
          { status: 200 },
        );
      },
    });

    const customSub = await customAdapter.submitCheck(
      {},
      {
        idempotencyKey: 'idem_custom',
        checkType: 'tls_sni',
        targetHost: '203.0.113.10',
        targetPort: 8443,
        targetSni: 'edge.example.com',
        probeSelection: { groups: ['cn_ct', 'cn_cm'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );
    expect(customUrl).toBe('https://custom.bt.example/api/v2/check/create');
    expect(customHeader).toBe('bt_custom_raw_key');
    expect(customBody).toMatchObject({
      check_kind: 'ssl_v2',
      host: '203.0.113.10',
      port: 8443,
      sni: 'edge.example.com',
      lines: ['ct', 'cm'],
    });
    expect(customSub).toMatchObject({
      mode: 'async',
      externalTaskId: 'job_999',
      estimatedCredits: 2,
    });
  });

  it('normalizes CN 3-ISP + overseas observations and sets connectedIpKnown accurately', async () => {
    const observedAt = Date.UTC(2026, 11, 7, 12, 0, 0);
    const adapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            code: 0,
            msg: 'ok',
            data: {
              task_id: 'bt_task_norm',
              status: 'completed',
              actual_credits: 4,
              results: [
                {
                  node_id: 'bt_sh_ct',
                  node_name: '上海电信',
                  country: 'CN',
                  isp: '电信',
                  resolved_ip: '203.0.113.10',
                  success: true,
                  loss_pct: 0,
                  rtt_min_ms: 14.2,
                  rtt_avg_ms: 18.5,
                  rtt_max_ms: 23.1,
                },
                {
                  node_id: 'bt_bj_cu',
                  node_name: '北京联通',
                  country: 'CN',
                  isp: 'CU',
                  // connected IP omitted -> connectedIpKnown must be false
                  success: true,
                  loss_pct: 0,
                  rtt_avg_ms: 25.0,
                },
                {
                  node_id: 'bt_gz_cm',
                  node_name: '广州移动',
                  country: 'CN',
                  isp: '移动',
                  resolved_ip: '-', // placeholder -> connectedIpKnown must be false
                  success: false,
                  loss_pct: 100,
                  error: 'connection timed out',
                },
                {
                  node_id: 'bt_jp_os',
                  node_name: '日本东京',
                  country: 'JP',
                  isp: '海外',
                  resolved_ip: '2001:db8::42',
                  success: true,
                  loss_pct: 0,
                  rtt_avg_ms: 42.3,
                  tls_cert_subject: 'CN=node.example.com',
                },
              ],
            },
          }),
          { status: 200 },
        ),
    });

    const polled = await adapter.pollResult({ nowMs: observedAt }, 'bt_task_norm');
    expect(polled.status).toBe('completed');
    expect(polled.actualCredits).toBe(4);
    expect(polled.observations).toHaveLength(4);

    for (const obs of polled.observations) {
      expect(() => NormalizedObservationSchema.parse(obs)).not.toThrow();
    }

    expect(polled.observations[0]).toMatchObject({
      probeCode: 'bt_sh_ct',
      probeGroup: 'cn_ct',
      probeLabel: '上海电信',
      resolvedIp: '203.0.113.10',
      ipVersion: 4,
      connectedIpKnown: true,
      success: true,
      lossPct: 0,
      rttMinMs: 14.2,
      rttAvgMs: 18.5,
      rttMaxMs: 23.1,
      errorClass: 'none',
      errorDetail: null,
      observedAt,
    });

    expect(polled.observations[1]).toMatchObject({
      probeCode: 'bt_bj_cu',
      probeGroup: 'cn_cu',
      resolvedIp: null,
      ipVersion: null,
      connectedIpKnown: false,
      success: true,
      rttAvgMs: 25,
      errorClass: 'none',
    });

    expect(polled.observations[2]).toMatchObject({
      probeCode: 'bt_gz_cm',
      probeGroup: 'cn_cm',
      resolvedIp: null,
      connectedIpKnown: false,
      success: false,
      lossPct: 100,
      errorClass: 'timeout',
    });

    expect(polled.observations[3]).toMatchObject({
      probeCode: 'bt_jp_os',
      probeGroup: 'overseas',
      resolvedIp: '2001:db8::42',
      ipVersion: 6,
      connectedIpKnown: true,
      success: true,
      rttAvgMs: 42.3,
      tlsCertSubject: 'CN=node.example.com',
      errorClass: 'none',
    });
  });

  it('handles pollResult in_progress, partial, expired (30-min TTL / 404 / biz code), failed, and non-object JSON', async () => {
    // 1. in_progress
    const inProgressAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            code: 0,
            data: {
              status: 'running',
              results: [
                {
                  node_id: 'n1',
                  isp: '电信',
                  status: 'finished',
                  success: true,
                  rtt_avg_ms: 12,
                  resolved_ip: '203.0.113.1',
                },
                {
                  node_id: 'n2',
                  isp: '联通',
                  status: 'running',
                },
              ],
            },
          }),
          { status: 200 },
        ),
    });
    const inProg = await inProgressAdapter.pollResult({}, 't_inprog');
    expect(inProg.status).toBe('in_progress');
    expect(inProg.retryAfterSec).toBe(10);
    expect(inProg.observations).toHaveLength(1);
    expect(inProg.observations[0]?.probeCode).toBe('n1');

    // 2. partial (explicit partial status OR completed with still-pending probes)
    const partialAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            code: 0,
            data: {
              status: 'completed',
              results: [
                { node_id: 'n1', isp: '电信', status: 'finished', success: true, rtt_avg_ms: 10 },
                { node_id: 'n2', isp: '移动', status: 'pending' },
              ],
            },
          }),
          { status: 200 },
        ),
    });
    const partial = await partialAdapter.pollResult({}, 't_partial');
    expect(partial.status).toBe('partial');
    expect(partial.observations).toHaveLength(1);

    // 3. expired via HTTP 404
    const http404Adapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () => new Response(JSON.stringify({ code: 404, msg: 'not found' }), { status: 404 }),
    });
    expect(await http404Adapter.pollResult({}, 't_404')).toEqual({
      status: 'expired',
      observations: [],
    });

    // 4. expired via business error code / Chinese message
    const bizExpiredAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(JSON.stringify({ code: 40410, msg: '任务结果已超过30分钟保留期，已过期' }), {
          status: 200,
        }),
    });
    expect(await bizExpiredAdapter.pollResult({}, 't_biz_exp')).toEqual({
      status: 'expired',
      observations: [],
    });

    // 5. expired via 30-min (1800s) TTL lapse based on created_at
    const nowMs = Date.UTC(2026, 11, 7, 13, 0, 0);
    const created31MinAgoSec = Math.floor((nowMs - 1860_000) / 1000);
    const ttlExpiredAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            code: 0,
            data: {
              status: 'in_progress',
              created_at: created31MinAgoSec,
              results: [],
            },
          }),
          { status: 200 },
        ),
    });
    expect(await ttlExpiredAdapter.pollResult({ nowMs }, 't_ttl_exp')).toEqual({
      status: 'expired',
      observations: [],
    });

    // 6. failed status
    const failedAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            code: 0,
            data: { status: 'failed', results: [] },
          }),
          { status: 200 },
        ),
    });
    expect(await failedAdapter.pollResult({}, 't_failed')).toEqual({
      status: 'failed',
      observations: [],
    });

    // 7. non-object JSON -> PROVIDER_OUTAGE (never TypeError)
    for (const badBody of ['null', '[]', '"unexpected"', '123', 'not-valid-json']) {
      const badJsonAdapter = new BtProbeAdapter({
        apiKey: 'bt_key',
        fetchImpl: async () =>
          new Response(badBody, {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
      });
      await expect(badJsonAdapter.pollResult({}, 't_bad')).rejects.toMatchObject({
        code: 'PROVIDER_OUTAGE',
        providerType: 'bt_probe',
      });
    }
  });

  it('lists probes and queries quota with strict payload validation', async () => {
    const nowMs = Date.UTC(2026, 11, 7, 14, 0, 0);
    const adapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async (input) => {
        const parsedUrl = new URL(String(input));
        if (parsedUrl.pathname.endsWith('/nodes') && parsedUrl.searchParams.get('area') === 'oversea') {
          return new Response(
            JSON.stringify({
              code: 0,
              data: {
                nodes: [
                  {
                    node_id: 'os_sg_1',
                    name: '新加坡',
                    country: 'SG',
                    isp: 'DigitalOcean',
                    online: true,
                  },
                ],
              },
            }),
            { status: 200 },
          );
        }
        if (parsedUrl.pathname.endsWith('/nodes')) {
          return new Response(
            JSON.stringify({
              code: 0,
              data: {
                nodes: [
                  {
                    node_id: 'ct_sh_1',
                    name: '上海电信',
                    country: 'CN',
                    region: '上海',
                    city: '上海',
                    isp: '电信',
                    asn: 4812,
                    supports_ipv6: true,
                    online: true,
                  },
                  {
                    node_id: 'cu_bj_1',
                    name: '北京联通',
                    country: 'CN',
                    region: '北京',
                    city: '北京',
                    isp: '联通',
                    supports_ipv6: false,
                    online: 1,
                  },
                  {
                    node_id: 'cm_gz_1',
                    name: '广州移动',
                    country: 'CN',
                    region: '广东',
                    city: '广州',
                    isp: '移动',
                    online: 0,
                  },
                ],
              },
            }),
            { status: 200 },
          );
        }
        expect(parsedUrl.pathname.endsWith('/balance')).toBe(true);
        return new Response(
          JSON.stringify({
            code: 0,
            data: {
              remaining_credits: 450,
              total_credits: 1000,
              rate_limit: 60,
              rate_limit_remaining: 55,
              rate_limit_reset: 30,
            },
          }),
          { status: 200 },
        );
      },
    });

    const probes = await adapter.listProbes({});
    expect(probes).toHaveLength(4);
    expect(probes[0]).toMatchObject({
      probeCode: 'ct_sh_1',
      displayName: '上海电信',
      country: 'CN',
      region: '上海',
      city: '上海',
      isp: '电信',
      asn: 4812,
      probeGroup: 'cn_ct',
      supportsIpv6: true,
      online: true,
    });
    expect(probes[1]?.probeGroup).toBe('cn_cu');
    expect(probes[1]?.online).toBe(true);
    expect(probes[2]?.probeGroup).toBe('cn_cm');
    expect(probes[2]?.online).toBe(false);
    expect(probes[3]?.probeGroup).toBe('overseas');

    const quota = await adapter.getQuota({ nowMs });
    expect(quota).toMatchObject({
      billingModel: 'per_probe_credit',
      remainingCredits: 450,
      totalCredits: 1000,
      rateLimitLimit: 60,
      rateLimitRemaining: 55,
      rateLimitResetSec: 30,
      authenticated: true,
      syncedAt: nowMs,
    });

    // Non-object quota payload -> PROVIDER_OUTAGE
    const badQuotaAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () => new Response(JSON.stringify([1, 2, 3]), { status: 200 }),
    });
    await expect(badQuotaAdapter.getQuota({})).rejects.toMatchObject({
      code: 'PROVIDER_OUTAGE',
      providerType: 'bt_probe',
    });

    // Non-array listProbes payload -> PROVIDER_OUTAGE
    const badProbesAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () => new Response(JSON.stringify({ code: 0, data: { unexpected: true } }), { status: 200 }),
    });
    await expect(badProbesAdapter.listProbes({})).rejects.toMatchObject({
      code: 'PROVIDER_OUTAGE',
      providerType: 'bt_probe',
    });
  });

  it('never leaks apiKey on the instance, in thrown errors, causes, observations, or logs', async () => {
    const secretKey = 'bt_ultra_secret_987654321_xyz';
    const { logger, entries } = makeCollectingLogger();

    const adapter = new BtProbeAdapter({
      apiKey: secretKey,
      cachedProbes: SAMPLE_CACHED_PROBES,
      logger,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            code: 500,
            msg: `upstream rejected key ${secretKey} and Bearer ${secretKey}`,
          }),
          { status: 502 },
        ),
    });

    // Instance serialization / reflection must not expose secret
    expect(JSON.stringify(adapter)).not.toContain(secretKey);
    expect(Object.keys(adapter)).not.toContain('apiKey');
    expect(Object.getOwnPropertyNames(adapter)).not.toContain('apiKey');

    let caught: unknown;
    try {
      await adapter.submitCheck(
        {},
        {
          idempotencyKey: 'k_leak_1',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      );
    } catch (err) {
      caught = err;
    }

    expect(isProviderError(caught)).toBe(true);
    const providerErr = caught as ProviderError;
    expect(providerErr.code).toBe('PROVIDER_OUTAGE');
    expect(providerErr.message).not.toContain(secretKey);
    expect(JSON.stringify(providerErr.cause ?? null)).not.toContain(secretKey);
    expect(JSON.stringify(entries)).not.toContain(secretKey);

    // Network error echoing raw key must also scrub both message and cause
    const netErrAdapter = new BtProbeAdapter({
      apiKey: secretKey,
      cachedProbes: SAMPLE_CACHED_PROBES,
      logger,
      fetchImpl: async () => {
        throw new Error(`socket failed with token ${secretKey}`);
      },
    });
    let netCaught: unknown;
    try {
      await netErrAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'k_leak_2',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      );
    } catch (err) {
      netCaught = err;
    }
    expect(isProviderError(netCaught)).toBe(true);
    expect((netCaught as ProviderError).code).toBe('SUBMIT_TIMEOUT_UNCERTAIN');
    expect((netCaught as ProviderError).message).not.toContain(secretKey);
    expect(JSON.stringify((netCaught as ProviderError).cause ?? null)).not.toContain(secretKey);
    expect(JSON.stringify(entries)).not.toContain(secretKey);
  });

  it('validates HTTP 5xx, validation 400/422, missing apiKey, and malformed submit responses', async () => {
    // Missing apiKey fails cleanly before sending request
    let fetchCalled = false;
    const noKeyAdapter = new BtProbeAdapter({
      apiKey: '   ',
      fetchImpl: async () => {
        fetchCalled = true;
        return new Response('{}', { status: 200 });
      },
    });
    await expect(noKeyAdapter.listProbes({})).rejects.toMatchObject({
      code: 'PROVIDER_OUTAGE',
      providerType: 'bt_probe',
    });
    expect(fetchCalled).toBe(false);

    // Invalid tcping port
    const validKeyAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      cachedProbes: SAMPLE_CACHED_PROBES,
      fetchImpl: async () => new Response(JSON.stringify({ code: 0, data: {} }), { status: 200 }),
    });
    await expect(
      validKeyAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'k_bad_port',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE' });

    // Empty targetHost
    await expect(
      validKeyAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'k_empty_host',
          checkType: 'icmp_ping',
          targetHost: '   ',
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'TARGET_UNREACHABLE' });

    // Submit response missing task_id -> PROVIDER_OUTAGE
    await expect(
      validKeyAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'k_missing_id',
          checkType: 'icmp_ping',
          targetHost: '203.0.113.10',
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE' });

    // HTTP 422 target error vs probe error
    const target422Adapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      cachedProbes: SAMPLE_CACHED_PROBES,
      fetchImpl: async () =>
        new Response(JSON.stringify({ code: 40001, msg: 'invalid target host' }), { status: 422 }),
    });
    await expect(
      target422Adapter.submitCheck(
        {},
        {
          idempotencyKey: 'k_422_t',
          checkType: 'icmp_ping',
          targetHost: 'bad..host',
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'TARGET_UNREACHABLE', httpStatus: 422 });

    const probe422Adapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      cachedProbes: SAMPLE_CACHED_PROBES,
      fetchImpl: async () =>
        new Response(JSON.stringify({ code: 40003, msg: '无可用探针节点' }), { status: 422 }),
    });
    await expect(
      probe422Adapter.submitCheck(
        {},
        {
          idempotencyKey: 'k_422_p',
          checkType: 'icmp_ping',
          targetHost: '203.0.113.10',
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE', httpStatus: 422 });
  });
});

describe('Provider registry bt_probe resolution', () => {
  it('registers bt_probe by default, decrypts credentials with AAD, and supports apiKey/api_key/key/token/raw string + configJson', async () => {
    expect(hasProviderFactory('bt_probe')).toBe(true);

    const credentialFormats: Array<{ label: string; plaintext: string; expectedKey: string }> = [
      { label: 'apiKey JSON', plaintext: JSON.stringify({ apiKey: 'bt_key_camel' }), expectedKey: 'bt_key_camel' },
      { label: 'api_key JSON', plaintext: JSON.stringify({ api_key: 'bt_key_snake' }), expectedKey: 'bt_key_snake' },
      { label: 'key JSON', plaintext: JSON.stringify({ key: 'bt_key_short' }), expectedKey: 'bt_key_short' },
      { label: 'token JSON', plaintext: JSON.stringify({ token: 'bt_key_token' }), expectedKey: 'bt_key_token' },
      { label: 'raw string', plaintext: 'bt_key_raw_string', expectedKey: 'bt_key_raw_string' },
    ];

    for (const fmt of credentialFormats) {
      const accountId = `prov_bt_${crypto.randomUUID()}`;
      const encrypted = await encryptSecret(
        env.APP_MASTER_KEY,
        fmt.plaintext,
        providerAccountCredentialsAad(accountId),
      );

      let seenUrl: URL | undefined;
      let seenAuth: string | null = null;
      let seenIdem: string | null = null;

      const adapter = await getProviderAdapter(
        {
          id: accountId,
          providerType: 'bt_probe',
          credentialsEncrypted: encrypted,
          configJson: JSON.stringify({
            baseUrl: 'https://bt.override.example/api/v1/open-api',
            supportsIdempotencyKey: true,
          }),
        },
        {
          masterKey: env.APP_MASTER_KEY,
          fetchImpl: async (input, init) => {
            seenUrl = new URL(String(input));
            const h = new Headers(init?.headers);
            seenAuth = h.get('Authorization');
            seenIdem = h.get('X-Idempotency-Key');
            return new Response(
              JSON.stringify({ error_code: 0, error: '', data: { id: 'bt_reg_1', max_node: 1 } }),
              { status: 200 },
            );
          },
        },
      );

      expect(adapter.type, fmt.label).toBe('bt_probe');
      expect(adapter.getCapabilities(), fmt.label).toMatchObject({
        billingModel: 'per_probe_credit',
        resultTtlSec: 1800,
        recommendedMinPollSec: 10,
        returnsConnectedIp: true,
        supportsIdempotencyKey: true,
      });

      await adapter.submitCheck(
        {},
        {
          idempotencyKey: `idem_${fmt.expectedKey}`,
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { probeCodes: ['1'] },
          timeoutMs: 5000,
        },
      );

      expect(`${seenUrl?.origin}${seenUrl?.pathname}`, fmt.label).toBe(
        'https://bt.override.example/api/v1/open-api/tasks/tcp',
      );
      expect(seenUrl?.searchParams.get('key'), fmt.label).toBe(fmt.expectedKey);
      expect(seenUrl?.searchParams.get('node_ids'), fmt.label).toBe('1');
      expect(seenAuth, fmt.label).toBeNull();
      expect(seenIdem, fmt.label).toBe(`idem_${fmt.expectedKey}`);
    }
  });

  it('loads probe_catalog_cache rows from D1 into BtProbeAdapter so submitCheck resolves groups without extra /nodes calls', async () => {
    await applyInitialMigration(env.DB);
    const db = createDb(env.DB);
    const nowMs = Date.now();
    const accountId = `prov_bt_d1_${crypto.randomUUID()}`;
    const encrypted = await encryptSecret(
      env.APP_MASTER_KEY,
      JSON.stringify({ apiKey: 'tbt_d1_cached_key' }),
      providerAccountCredentialsAad(accountId),
    );

    await db.insert(providerAccounts).values({
      id: accountId,
      providerType: 'bt_probe',
      name: 'BT D1 Cache Test',
      enabled: 1,
      priority: 50,
      credentialsEncrypted: encrypted,
      configJson: '{}',
      capabilitiesJson: '{}',
      createdAt: nowMs,
      updatedAt: nowMs,
    });

    await db.insert(probeCatalogCache).values([
      {
        id: `probe_${crypto.randomUUID()}`,
        providerAccountId: accountId,
        probeCode: '1',
        displayName: '北京 电信',
        country: 'CN',
        region: '北京',
        isp: '电信',
        probeGroup: 'cn_ct',
        supportsIpv6: 0,
        online: 1,
        syncedAt: nowMs,
      },
      {
        id: `probe_${crypto.randomUUID()}`,
        providerAccountId: accountId,
        probeCode: '-840',
        displayName: '美国 海外',
        country: null,
        region: '美国',
        isp: '海外',
        probeGroup: 'overseas',
        supportsIpv6: 0,
        online: 1,
        syncedAt: nowMs,
      },
    ]);

    const seenPaths: string[] = [];
    let seenNodeIds: string | null = null;
    const adapter = await getProviderAdapter(
      {
        id: accountId,
        providerType: 'bt_probe',
        credentialsEncrypted: encrypted,
        configJson: '{}',
      },
      {
        masterKey: env.APP_MASTER_KEY,
        db,
        fetchImpl: async (input) => {
          const url = new URL(String(input));
          seenPaths.push(url.pathname);
          seenNodeIds = url.searchParams.get('node_ids');
          return new Response(
            JSON.stringify({ error_code: 0, error: '', data: { id: 'v2-d1-1', max_node: 2 } }),
            { status: 200 },
          );
        },
      },
    );

    const sub = await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'idem_d1_cache',
        checkType: 'tcping',
        targetHost: '1.1.1.1',
        targetPort: 443,
        probeSelection: { groups: ['cn_ct', 'overseas'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );

    expect(sub.externalTaskId).toBe('tcp:v2-d1-1');
    expect(seenPaths).toEqual(['/api/v1/open-api/tasks/tcp']);
    expect(seenNodeIds).toBe('1,-840');
  });

  it('rejects missing masterKey or mismatched AAD for bt_probe and safely ignores invalid mapper config overrides', async () => {
    const accountId = `prov_bt_err_${crypto.randomUUID()}`;
    const encrypted = await encryptSecret(
      env.APP_MASTER_KEY,
      JSON.stringify({ apiKey: 'bt_aad_key' }),
      providerAccountCredentialsAad(accountId),
    );

    await expect(
      getProviderAdapter({
        id: accountId,
        providerType: 'bt_probe',
        credentialsEncrypted: encrypted,
        configJson: '{}',
      }),
    ).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE', providerType: 'bt_probe' });

    await expect(
      getProviderAdapter(
        {
          id: 'prov_bt_wrong_id',
          providerType: 'bt_probe',
          credentialsEncrypted: encrypted,
          configJson: '{}',
        },
        { masterKey: env.APP_MASTER_KEY },
      ),
    ).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE', providerType: 'bt_probe' });

    // Malformed mapper overrides inside configJson fall back to defaults instead of throwing TypeError
    const adapter = await getProviderAdapter(
      {
        id: accountId,
        providerType: 'bt_probe',
        credentialsEncrypted: encrypted,
        configJson: JSON.stringify({
          mapper: {
            successCodes: 'not-an-array',
            taskIdResponseKeys: [123, ''],
          },
        }),
      },
      {
        masterKey: env.APP_MASTER_KEY,
        fetchImpl: async () =>
          new Response(JSON.stringify({ code: 0, data: { task_id: 'bt_safe_1' } }), {
            status: 200,
          }),
      },
    );

    const sub = await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'idem_safe',
        checkType: 'tcping',
        targetHost: '203.0.113.10',
        targetPort: 443,
        probeSelection: { probeCodes: ['1'] },
        timeoutMs: 5000,
      },
    );
    expect(sub.externalTaskId).toBe('tcp:bt_safe_1');
  });

  it('enforces timeoutMs on hanging fetchImpl, supports POST/query poll overrides, DNS-only success, and expires_at TTL', async () => {
    // 1a. Hanging fetchImpl during submitCheck (with cachedProbes) aborts on req.timeoutMs -> SUBMIT_TIMEOUT_UNCERTAIN
    const hangingAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      cachedProbes: SAMPLE_CACHED_PROBES,
      fetchImpl: () => new Promise<Response>(() => {}),
    });
    await expect(
      hangingAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'idem_hang_fetch',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 35,
        },
      ),
    ).rejects.toMatchObject({ code: 'SUBMIT_TIMEOUT_UNCERTAIN', providerType: 'bt_probe' });

    // 1b. Hanging lazy /nodes resolution inside submitCheck also respects req.timeoutMs -> PROVIDER_OUTAGE (no paid submit attempted)
    const hangingNodesAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: () => new Promise<Response>(() => {}),
    });
    await expect(
      hangingNodesAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'idem_hang_nodes',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 35,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE', providerType: 'bt_probe' });

    // 2. POST pollResult + query param + DNS answers without rtt + offline probe + timestamp-like non-IP
    let seenPollUrl = '';
    let seenPollMethod = '';
    let seenPollBody: unknown;
    const postPollAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      endpoints: {
        pollResultPath: '/tasks/detail',
        pollResultMethod: 'POST',
        pollTaskIdQueryParam: 'tid',
      },
      fetchImpl: async (input, init) => {
        seenPollUrl = String(input);
        seenPollMethod = init?.method ?? 'GET';
        seenPollBody = init?.body ? JSON.parse(String(init.body)) : undefined;
        return new Response(
          JSON.stringify({
            code: 0,
            data: {
              status: 'completed',
              results: [
                {
                  node_id: 'dns_ct',
                  isp: '电信',
                  answers: [{ type: 'A', value: '198.51.100.77' }],
                },
                {
                  node_id: 'bad_ip_cu',
                  isp: '联通',
                  resolved_ip: '12:34:56', // timestamp-like non-IP must NOT be accepted as IPv6
                  success: false,
                  error: '连接超时',
                },
                {
                  node_id: 'offline_cm',
                  isp: '移动',
                  status: 'offline',
                  error: '探针离线',
                },
              ],
            },
          }),
          { status: 200 },
        );
      },
    });

    const polled = await postPollAdapter.pollResult({}, 'task_post_1');
    expect(seenPollMethod).toBe('POST');
    expect(seenPollUrl).toBe(`${DEFAULT_BT_PROBE_BASE_URL}/tasks/detail?tid=task_post_1&key=bt_key`);
    expect(seenPollBody).toEqual({ task_id: 'task_post_1' });
    expect(polled.status).toBe('completed');
    expect(polled.actualCredits).toBe(1); // t.bt.cn bills only succeeded probes (0 for timeout/offline)
    expect(polled.observations[0]).toMatchObject({
      probeCode: 'dns_ct',
      probeGroup: 'cn_ct',
      resolvedIp: '198.51.100.77',
      ipVersion: 4,
      connectedIpKnown: true,
      success: true,
      errorClass: 'none',
    });
    expect(polled.observations[1]).toMatchObject({
      probeCode: 'bad_ip_cu',
      probeGroup: 'cn_cu',
      resolvedIp: null,
      ipVersion: null,
      connectedIpKnown: false,
      success: false,
      errorClass: 'timeout',
    });
    expect(polled.observations[2]).toMatchObject({
      probeCode: 'offline_cm',
      probeGroup: 'cn_cm',
      connectedIpKnown: false,
      success: false,
      errorClass: 'probe_error',
    });

    // 3. Past expires_at triggers status: 'expired'
    const nowMs = Date.UTC(2026, 11, 7, 15, 0, 0);
    const expiresAtAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            code: 0,
            data: {
              status: 'running',
              expires_at: new Date(nowMs - 5_000).toISOString(),
              results: [],
            },
          }),
          { status: 200 },
        ),
    });
    expect(await expiresAtAdapter.pollResult({ nowMs }, 'task_exp_at')).toEqual({
      status: 'expired',
      observations: [],
    });
  });
});

describe('BtProbeAdapter error classification, observation normalization, and abort guards', () => {
  it('classifies provider auth and IP-whitelist business errors as PROVIDER_OUTAGE and restricts TARGET_UNREACHABLE to submitCheck', async () => {
    const authWhitelistPayloads: Array<{ status: number; body: Record<string, unknown> }> = [
      { status: 200, body: { code: 403, msg: 'Client IP 1.2.3.4 not in whitelist' } },
      { status: 200, body: { code: -1, msg: '当前IP不在白名单' } },
      { status: 400, body: { code: 403, msg: 'Client IP 1.2.3.4 not in whitelist' } },
      { status: 422, body: { code: -1, msg: '当前IP不在白名单' } },
    ];

    for (const tc of authWhitelistPayloads) {
      const adapter = new BtProbeAdapter({
        apiKey: 'bt_key',
        fetchImpl: async () => new Response(JSON.stringify(tc.body), { status: tc.status }),
      });
      await expect(
        adapter.submitCheck(
          {},
          {
            idempotencyKey: 'idem_wl',
            checkType: 'tcping',
            targetHost: '203.0.113.10',
            targetPort: 443,
            probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
            timeoutMs: 5000,
          },
        ),
        `status=${tc.status} msg=${String(tc.body.msg)}`,
      ).rejects.toMatchObject({
        code: 'PROVIDER_OUTAGE',
        providerType: 'bt_probe',
      });
    }

    // Target validation error on submitCheck (e.g. forbidden/private target IP) still maps to TARGET_UNREACHABLE
    const forbiddenTargetSubmitAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      cachedProbes: SAMPLE_CACHED_PROBES,
      fetchImpl: async () =>
        new Response(JSON.stringify({ code: 40001, msg: 'forbidden target ip 127.0.0.1' }), {
          status: 422,
        }),
    });
    await expect(
      forbiddenTargetSubmitAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'idem_forbid_target',
          checkType: 'tcping',
          targetHost: '127.0.0.1',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({
      code: 'TARGET_UNREACHABLE',
      providerType: 'bt_probe',
    });

    // Non-submit endpoints must never emit TARGET_UNREACHABLE even if code/msg references target/host
    const nonSubmitTargetMsgAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(JSON.stringify({ code: 40001, msg: 'invalid target host' }), { status: 200 }),
    });
    await expect(nonSubmitTargetMsgAdapter.listProbes({})).rejects.toMatchObject({
      code: 'PROVIDER_OUTAGE',
      providerType: 'bt_probe',
    });
    await expect(nonSubmitTargetMsgAdapter.getQuota({})).rejects.toMatchObject({
      code: 'PROVIDER_OUTAGE',
      providerType: 'bt_probe',
    });
    await expect(nonSubmitTargetMsgAdapter.pollResult({}, 'bt_t_non_sub')).rejects.toMatchObject({
      code: 'PROVIDER_OUTAGE',
      providerType: 'bt_probe',
    });

    // Non-submit HTTP 400 with generic host error also maps to PROVIDER_OUTAGE
    const nonSubmit400Adapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(JSON.stringify({ code: 40001, msg: 'invalid target host' }), { status: 400 }),
    });
    await expect(nonSubmit400Adapter.listProbes({})).rejects.toMatchObject({
      code: 'PROVIDER_OUTAGE',
      providerType: 'bt_probe',
    });
  });

  it('handles rtt=0 explicit errors, nested outer status/error/timestamp, and ignores outer bare probe ip', async () => {
    const outerObservedAt = Date.UTC(2026, 11, 7, 16, 30, 0);
    const defaultObservedAt = Date.UTC(2026, 11, 7, 16, 0, 0);

    const adapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            code: 0,
            data: {
              status: 'completed',
              results: [
                {
                  node_id: 'n_err0',
                  isp: '电信',
                  status: 'finished',
                  time_ms: 0,
                  error: 'connection refused',
                },
                {
                  node_id: 'n_benign',
                  isp: '电信',
                  time_ms: 12,
                  raw_output: 'Reply from target',
                  msg: 'ok',
                },
                {
                  node_id: 'n_nested_offline',
                  isp: '联通',
                  status: 'offline',
                  error: '探针离线',
                  observed_at: outerObservedAt,
                  result: {},
                },
                {
                  node_id: 'n_nested_probe_ip',
                  isp: '移动',
                  ip: '198.51.100.9',
                  result: {
                    success: true,
                    rtt_avg_ms: 15,
                  },
                },
                {
                  node_id: 'n_nested_target_ip',
                  isp: '移动',
                  ip: '198.51.100.9',
                  resolved_ip: '203.0.113.10',
                  result: {
                    success: true,
                    rtt_avg_ms: 17,
                  },
                },
              ],
            },
          }),
          { status: 200 },
        ),
    });

    const polled = await adapter.pollResult({ nowMs: defaultObservedAt }, 't_norm_fixes');
    expect(polled.status).toBe('completed');
    expect(polled.observations).toHaveLength(5);

    for (const obs of polled.observations) {
      expect(() => NormalizedObservationSchema.parse(obs)).not.toThrow();
    }

    // 1. rtt=0 with explicit error field must be marked failed, not healthy
    expect(polled.observations[0]).toMatchObject({
      probeCode: 'n_err0',
      success: false,
      lossPct: 100,
      errorClass: 'target_unreachable',
      errorDetail: 'connection refused',
    });

    // 2. Benign raw_output/msg must not falsely trigger failure
    expect(polled.observations[1]).toMatchObject({
      probeCode: 'n_benign',
      success: true,
      rttAvgMs: 12,
      errorClass: 'none',
      errorDetail: null,
    });

    // 3. Nested result: {} must still inspect outer status/error/observed_at
    expect(polled.observations[2]).toMatchObject({
      probeCode: 'n_nested_offline',
      probeGroup: 'cn_cu',
      success: false,
      errorClass: 'probe_error',
      errorDetail: '探针离线',
      observedAt: outerObservedAt,
    });

    // 4. Nested result without target IP must NOT fall back to outer bare probe `ip`
    expect(polled.observations[3]).toMatchObject({
      probeCode: 'n_nested_probe_ip',
      probeGroup: 'cn_cm',
      resolvedIp: null,
      ipVersion: null,
      connectedIpKnown: false,
      success: true,
    });

    // 5. Nested result CAN still fall back to explicit outer `resolved_ip`
    expect(polled.observations[4]).toMatchObject({
      probeCode: 'n_nested_target_ip',
      probeGroup: 'cn_cm',
      resolvedIp: '203.0.113.10',
      ipVersion: 4,
      connectedIpKnown: true,
      success: true,
    });
  });

  it('returns expired on non-2xx pollResult responses with expired business codes or messages', async () => {
    const http400Expired = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(JSON.stringify({ code: 40410, msg: '任务结果已过期' }), { status: 400 }),
    });
    expect(await http400Expired.pollResult({}, 't_exp_400')).toEqual({
      status: 'expired',
      observations: [],
    });

    const http422Expired = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () =>
        new Response(JSON.stringify({ code: 40099, msg: 'task expired beyond 30m ttl' }), {
          status: 422,
        }),
    });
    expect(await http422Expired.pollResult({}, 't_exp_422')).toEqual({
      status: 'expired',
      observations: [],
    });
  });

  it('skips fetchImpl when ctx.signal is already aborted and cancels late-resolving response bodies after abort', async () => {
    let submitCalls = 0;
    const preAbortedSubmitAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      cachedProbes: SAMPLE_CACHED_PROBES,
      fetchImpl: async () => {
        submitCalls += 1;
        return new Response(JSON.stringify({ code: 0, data: { task_id: 'should_not_run' } }), {
          status: 200,
        });
      },
    });
    await expect(
      preAbortedSubmitAdapter.submitCheck(
        { signal: AbortSignal.abort(new DOMException('already cancelled', 'AbortError')) },
        {
          idempotencyKey: 'idem_pre_aborted',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'SUBMIT_TIMEOUT_UNCERTAIN', providerType: 'bt_probe' });
    expect(submitCalls).toBe(0);

    let pollCalls = 0;
    const preAbortedPollAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      fetchImpl: async () => {
        pollCalls += 1;
        return new Response('{}', { status: 200 });
      },
    });
    await expect(
      preAbortedPollAdapter.pollResult(
        { signal: AbortSignal.abort(new DOMException('poll cancelled', 'AbortError')) },
        'bt_t_cancelled',
      ),
    ).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE', providerType: 'bt_probe' });
    expect(pollCalls).toBe(0);

    // Late-resolving fetchImpl after timeoutMs must cancel response body stream
    let resolveLateFetch: ((res: Response) => void) | undefined;
    let bodyCancelled = false;
    const lateStream = new ReadableStream<Uint8Array>({
      start() {},
      cancel() {
        bodyCancelled = true;
      },
    });
    const lateResponse = new Response(lateStream, { status: 200 });

    const lateResolveAdapter = new BtProbeAdapter({
      apiKey: 'bt_key',
      cachedProbes: SAMPLE_CACHED_PROBES,
      fetchImpl: () =>
        new Promise<Response>((resolve) => {
          resolveLateFetch = resolve;
        }),
    });

    await expect(
      lateResolveAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'idem_late_res',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 25,
        },
      ),
    ).rejects.toMatchObject({ code: 'SUBMIT_TIMEOUT_UNCERTAIN', providerType: 'bt_probe' });

    resolveLateFetch?.(lateResponse);
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(bodyCancelled).toBe(true);
  });

  it('does not mask pollResult 401/402/403/429/5xx or auth/quota expired errors as normal 30-min task expiry', async () => {
    const cases: Array<{
      label: string;
      status: number;
      body: string;
      headers?: Record<string, string>;
      expectedCode: string;
      expectedRetryAfterSec?: number;
    }> = [
      {
        label: 'HTTP 401 API key expired',
        status: 401,
        body: JSON.stringify({ code: 401, msg: 'API key expired' }),
        expectedCode: 'PROVIDER_OUTAGE',
      },
      {
        label: 'HTTP 402 套餐已过期',
        status: 402,
        body: JSON.stringify({ code: 402, msg: '套餐已过期' }),
        expectedCode: 'PROVIDER_QUOTA_EXHAUSTED',
      },
      {
        label: 'HTTP 403 签名已过期',
        status: 403,
        body: JSON.stringify({ code: 403, msg: '签名已过期' }),
        expectedCode: 'PROVIDER_OUTAGE',
      },
      {
        label: 'HTTP 200 code=401 Token expired',
        status: 200,
        body: JSON.stringify({ code: 401, msg: 'Token expired' }),
        expectedCode: 'PROVIDER_OUTAGE',
      },
      {
        label: 'HTTP 200 code=-1 密钥已过期',
        status: 200,
        body: JSON.stringify({ code: -1, msg: '密钥已过期' }),
        expectedCode: 'PROVIDER_OUTAGE',
      },
      {
        label: 'HTTP 429 rate limit ttl expired',
        status: 429,
        body: 'rate limit ttl expired',
        headers: { 'Retry-After': '12' },
        expectedCode: 'PROVIDER_RATE_LIMITED',
        expectedRetryAfterSec: 12,
      },
      {
        label: 'HTTP 502 upstream server not found',
        status: 502,
        body: 'upstream server not found',
        expectedCode: 'PROVIDER_OUTAGE',
      },
      {
        label: 'HTTP 503 gateway ttl expired',
        status: 503,
        body: 'gateway ttl expired',
        expectedCode: 'PROVIDER_OUTAGE',
      },
    ];

    for (const tc of cases) {
      const adapter = new BtProbeAdapter({
        apiKey: 'bt_key',
        fetchImpl: async () =>
          new Response(tc.body, {
            status: tc.status,
            headers: tc.headers,
          }),
      });

      await expect(adapter.pollResult({}, 'bt_poll_err_case'), tc.label).rejects.toMatchObject({
        code: tc.expectedCode,
        httpStatus: tc.status,
        providerType: 'bt_probe',
        ...(tc.expectedRetryAfterSec !== undefined
          ? { retryAfterSec: tc.expectedRetryAfterSec }
          : {}),
      });
    }
  });

  it('wraps invalid header characters in apiKey into redacted PROVIDER_OUTAGE (I8b)', async () => {
    const poisonedSecret = 'bt_super_secret_token\r\nX-Injected: evil';
    let fetchCalled = false;
    const adapter = new BtProbeAdapter({
      apiKey: poisonedSecret,
      fetchImpl: async () => {
        fetchCalled = true;
        return new Response('{}', { status: 200 });
      },
    });

    let caught: unknown;
    try {
      await adapter.getQuota({});
    } catch (err) {
      caught = err;
    }

    expect(fetchCalled).toBe(false);
    expect(caught).toBeInstanceOf(ProviderError);
    expect((caught as ProviderError).code).toBe('PROVIDER_OUTAGE');
    expect((caught as ProviderError).providerType).toBe('bt_probe');
    expect((caught as ProviderError).message).not.toContain('bt_super_secret_token');
    expect((caught as ProviderError).message).not.toContain('X-Injected');
  });
});

describe('BtProbeAdapter live t.bt.cn /api/v1/open-api protocol contract', () => {
  it('uses query ?key= auth on /balance and /nodes (+ area=oversea with negative IDs & numeric isp_code)', async () => {
    const seenRequests: Array<{ method: string; url: URL; headers: Headers }> = [];
    const adapter = new BtProbeAdapter({
      apiKey: 'tbt_live_secret_xyz',
      fetchImpl: async (input, init) => {
        const url = new URL(String(input));
        seenRequests.push({
          method: init?.method ?? 'GET',
          url,
          headers: new Headers(init?.headers),
        });
        if (url.pathname.endsWith('/balance')) {
          return new Response(
            JSON.stringify({
              status: 0,
              msg: '获取成功',
              available_credits: 30844,
              frozen_credits: 0,
            }),
            { status: 200 },
          );
        }
        if (url.pathname.endsWith('/nodes') && url.searchParams.get('area') === 'oversea') {
          return new Response(
            JSON.stringify({
              status: 0,
              msg: '获取成功',
              list: [
                { id: -840, node_name: '美国', isp_name: '海外', isp_code: 7 },
                { id: -100, node_name: '保加利亚', isp_name: '海外', isp_code: 7 },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.pathname.endsWith('/nodes')) {
          return new Response(
            JSON.stringify({
              status: 0,
              msg: '获取成功',
              list: [
                { id: 1, node_name: '北京', isp_name: '电信', isp_code: 2 },
                { id: 2, node_name: '北京', isp_name: '移动', isp_code: 3 },
                { id: 3, node_name: '北京', isp_name: '联通', isp_code: 4 },
                { id: 94, node_name: '香港', isp_name: '港澳台', isp_code: 8 },
              ],
            }),
            { status: 200 },
          );
        }
        return new Response('{}', { status: 404 });
      },
    });

    expect(adapter.getCapabilities()).toMatchObject({
      returnsConnectedIp: true,
      supportsIdempotencyKey: true,
      billingModel: 'per_probe_credit',
      resultTtlSec: 1800,
      recommendedMinPollSec: 10,
    });

    const quota = await adapter.getQuota({ nowMs: 1765000000000 });
    expect(quota?.remainingCredits).toBe(30844);
    expect(quota?.authenticated).toBe(true);
    expect(seenRequests[0]?.url.pathname).toBe('/api/v1/open-api/balance');
    expect(seenRequests[0]?.url.searchParams.get('key')).toBe('tbt_live_secret_xyz');
    expect(seenRequests[0]?.headers.get('Authorization')).toBeNull();

    const probes = await adapter.listProbes({ nowMs: 1765000000000 });
    expect(probes).toHaveLength(6);
    expect(probes.find((p) => p.probeCode === '1')).toMatchObject({
      probeGroup: 'cn_ct',
      displayName: '北京 电信',
      country: 'CN',
      region: '北京',
      isp: '电信',
      online: true,
    });
    expect(probes.find((p) => p.probeCode === '2')?.probeGroup).toBe('cn_cm');
    expect(probes.find((p) => p.probeCode === '3')?.probeGroup).toBe('cn_cu');
    expect(probes.find((p) => p.probeCode === '94')).toMatchObject({
      probeGroup: 'overseas',
      country: 'HK',
      region: '香港',
    });
    expect(probes.find((p) => p.probeCode === '-840')).toMatchObject({
      probeGroup: 'overseas',
      displayName: '美国 海外',
    });
    expect(probes.find((p) => p.probeCode === '-100')).toMatchObject({
      probeGroup: 'overseas',
      displayName: '保加利亚 海外',
    });
  });

  it('submits TCP/PING/DNS/SSL via per-type query endpoints, auto-resolves node_ids, and normalizes microsecond + object-error + SSL poll payloads', async () => {
    const calls: Array<{ method: string; url: URL; body: string | null; headers: Headers }> = [];
    const adapter = new BtProbeAdapter({
      apiKey: 'tbt_submit_secret_999',
      fetchImpl: async (input, init) => {
        const url = new URL(String(input));
        calls.push({
          method: init?.method ?? 'GET',
          url,
          body: typeof init?.body === 'string' ? init.body : null,
          headers: new Headers(init?.headers),
        });

        // Lazy probe catalog resolution (free)
        if (url.pathname.endsWith('/nodes') && url.searchParams.get('area') === 'oversea') {
          return new Response(
            JSON.stringify({
              status: 0,
              msg: '获取成功',
              list: [{ id: -840, node_name: '美国', isp_name: '海外', isp_code: 7 }],
            }),
            { status: 200 },
          );
        }
        if (url.pathname.endsWith('/nodes')) {
          return new Response(
            JSON.stringify({
              status: 0,
              msg: '获取成功',
              list: [
                { id: 1, node_name: '北京', isp_name: '电信', isp_code: 2 },
                { id: 2, node_name: '北京', isp_name: '移动', isp_code: 3 },
                { id: 3, node_name: '北京', isp_name: '联通', isp_code: 4 },
              ],
            }),
            { status: 200 },
          );
        }

        // Task submissions
        if (init?.method === 'POST' && url.pathname.endsWith('/tasks/tcp')) {
          return new Response(
            JSON.stringify({
              error_code: 0,
              error: '',
              data: { id: 'v2-tcp-1', max_node: 2 },
            }),
            { status: 200 },
          );
        }
        if (init?.method === 'POST' && url.pathname.endsWith('/tasks/ping')) {
          return new Response(
            JSON.stringify({
              error_code: 0,
              error: '',
              data: { id: 'v2-ping-1', max_node: 1 },
            }),
            { status: 200 },
          );
        }
        if (init?.method === 'POST' && url.pathname.endsWith('/tasks/dns')) {
          return new Response(
            JSON.stringify({
              error_code: 0,
              error: '',
              data: { id: 'v2-dns-1', max_node: 1 },
            }),
            { status: 200 },
          );
        }
        if (init?.method === 'POST' && url.pathname.endsWith('/tasks/ssl')) {
          return new Response(
            JSON.stringify({
              error_code: 0,
              error: '',
              data: { id: 'ssl-abc123', max_node: 1 },
            }),
            { status: 200 },
          );
        }

        // Poll responses matching exact live t.bt.cn payloads
        if (url.pathname.endsWith('/tasks/tcp/v2-tcp-1')) {
          return new Response(
            JSON.stringify({
              error_code: 0,
              error: '',
              done: true,
              id: 'v2-tcp-1',
              max_node: 2,
              list: [
                {
                  status: 'failed',
                  node_id: 1,
                  node_name: '北京电信',
                  host: '1.1.1.1',
                  ip_family: 'ipv4',
                  response_ip: '1.1.1.1',
                  connect: 4000218,
                  total: 4000218,
                  open: null,
                  error: {
                    code: 'TCP_CONNECT_FAILED',
                    message: '检测节点未能完成本次拨测',
                    message_v1: 'dial tcp4 1.1.1.1:443: i/o timeout',
                  },
                },
                {
                  status: 'succeeded',
                  node_id: -840,
                  node_name: '美国',
                  host: '1.1.1.1',
                  ip_family: 'ipv4',
                  response_ip: '1.1.1.1',
                  connect: 3016,
                  total: 3016,
                  open: true,
                  error: null,
                },
              ],
            }),
            { status: 200 },
          );
        }

        if (url.pathname.endsWith('/tasks/ping/v2-ping-1')) {
          return new Response(
            JSON.stringify({
              error_code: 0,
              error: '',
              done: true,
              id: 'v2-ping-1',
              max_node: 1,
              list: [
                {
                  status: 'succeeded',
                  node_id: 2,
                  node_name: '北京移动',
                  host: 'www.baidu.com',
                  ip_family: 'ipv4',
                  response_ip: '110.242.69.21',
                  total: 647838,
                  sent: 4,
                  received: 4,
                  loss_percent: 0,
                  min_rtt_us: 11072,
                  avg_rtt_us: 11091,
                  max_rtt_us: 11115,
                  jitter_us: 16,
                  error: null,
                },
              ],
            }),
            { status: 200 },
          );
        }

        if (url.pathname.endsWith('/tasks/dns/v2-dns-1')) {
          return new Response(
            JSON.stringify({
              error_code: 0,
              error: '',
              done: true,
              id: 'v2-dns-1',
              max_node: 1,
              list: [
                {
                  status: 'succeeded',
                  node_id: 3,
                  node_name: '北京联通',
                  host: 'www.baidu.com',
                  ip_family: 'dual',
                  response_ip: '2408:871a:2100:186c:0:ff:b07e:3fbc',
                  total: 295,
                  record_type: 'AAAA',
                  records: ['2408:871a:2100:186c:0:ff:b07e:3fbc'],
                  error: null,
                },
              ],
            }),
            { status: 200 },
          );
        }

        if (url.pathname.endsWith('/tasks/ssl/ssl-abc123')) {
          return new Response(
            JSON.stringify({
              error_code: 0,
              error: '',
              done: true,
              id: 'ssl-abc123',
              max_node: 1,
              list: [
                {
                  host: 'bt.cn',
                  ssl_status: 'VALID',
                  status_label: '正常',
                  checked_at: 1796741113,
                  certificate: { subject: '*.bt.cn' },
                  server: { resolved_ip: '**********' },
                  report: { scan: { duration_ms: 259, complete: true } },
                },
              ],
            }),
            { status: 200 },
          );
        }

        return new Response(
          JSON.stringify({ error_code: 4041, error: '任务不存在或已过期' }),
          { status: 404 },
        );
      },
    });

    // 1. TCP submit resolving groups -> concrete node_ids lazily from /nodes
    const tcpSub = await adapter.submitCheck(
      { nowMs: 1765000000000, requestId: 'req_tcp_1' },
      {
        idempotencyKey: 'idem_tcp_1',
        checkType: 'tcping',
        targetHost: '1.1.1.1',
        targetPort: 443,
        probeSelection: { groups: ['cn_ct', 'overseas'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );
    expect(tcpSub.externalTaskId).toBe('tcp:v2-tcp-1');
    expect(tcpSub.estimatedCredits).toBe(2);

    const tcpCall = calls.find((c) => c.method === 'POST' && c.url.pathname.endsWith('/tasks/tcp'));
    expect(tcpCall).toBeDefined();
    expect(tcpCall?.body).toBeNull();
    expect(tcpCall?.url.searchParams.get('key')).toBe('tbt_submit_secret_999');
    expect(tcpCall?.url.searchParams.get('node_ids')).toBe('1,-840');
    expect(tcpCall?.url.searchParams.get('host')).toBe('1.1.1.1');
    expect(tcpCall?.url.searchParams.get('port')).toBe('443');
    expect(tcpCall?.headers.get('X-Idempotency-Key')).toBe('idem_tcp_1');
    expect(tcpCall?.headers.get('X-Request-Id')).toBe('req_tcp_1');

    const tcpPoll = await adapter.pollResult({ nowMs: 1765000010000 }, tcpSub.externalTaskId!);
    expect(tcpPoll.status).toBe('completed');
    expect(tcpPoll.actualCredits).toBe(1); // only 1 succeeded probe billed
    expect(tcpPoll.observations).toHaveLength(2);
    for (const obs of tcpPoll.observations) {
      expect(() => NormalizedObservationSchema.parse(obs)).not.toThrow();
    }
    expect(tcpPoll.observations[0]).toMatchObject({
      probeCode: '1',
      probeGroup: 'cn_ct',
      probeLabel: '北京电信',
      ipVersion: 4,
      resolvedIp: '1.1.1.1',
      connectedIpKnown: true,
      success: false,
      rttAvgMs: null, // failed timeout duration is NOT reported as healthy RTT
      errorClass: 'timeout',
    });
    expect(tcpPoll.observations[0]?.errorDetail).toContain('i/o timeout');
    expect(tcpPoll.observations[1]).toMatchObject({
      probeCode: '-840',
      probeGroup: 'overseas',
      probeLabel: '美国',
      ipVersion: 4,
      resolvedIp: '1.1.1.1',
      connectedIpKnown: true,
      success: true,
      rttAvgMs: 3.016, // 3016 us -> 3.016 ms
      errorClass: 'none',
    });

    // 2. PING submit + poll (microseconds -> ms)
    const pingSub = await adapter.submitCheck(
      { nowMs: 1765000000000 },
      {
        idempotencyKey: 'idem_ping_1',
        checkType: 'icmp_ping',
        targetHost: 'www.baidu.com',
        probeSelection: { probeCodes: ['bt:2'] },
        timeoutMs: 5000,
      },
    );
    expect(pingSub.externalTaskId).toBe('ping:v2-ping-1');
    const pingPoll = await adapter.pollResult({ nowMs: 1765000010000 }, pingSub.externalTaskId!);
    expect(pingPoll.status).toBe('completed');
    expect(pingPoll.actualCredits).toBe(1);
    expect(pingPoll.observations[0]).toMatchObject({
      probeCode: '2',
      probeGroup: 'cn_cm',
      resolvedIp: '110.242.69.21',
      connectedIpKnown: true,
      success: true,
      lossPct: 0,
      rttMinMs: 11.072,
      rttAvgMs: 11.091,
      rttMaxMs: 11.115,
    });

    // 3. DNS AAAA submit + poll
    const dnsSub = await adapter.submitCheck(
      { nowMs: 1765000000000 },
      {
        idempotencyKey: 'idem_dns_1',
        checkType: 'dns',
        targetHost: 'www.baidu.com',
        ipVersion: 6,
        probeSelection: { groups: ['cn_cu'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );
    const dnsCall = calls.find((c) => c.method === 'POST' && c.url.pathname.endsWith('/tasks/dns'));
    expect(dnsCall?.url.searchParams.get('record_type')).toBe('AAAA');
    expect(dnsCall?.url.searchParams.get('node_ids')).toBe('3');
    expect(dnsSub.externalTaskId).toBe('dns:v2-dns-1');
    const dnsPoll = await adapter.pollResult({ nowMs: 1765000010000 }, dnsSub.externalTaskId!);
    expect(dnsPoll.observations[0]).toMatchObject({
      probeCode: '3',
      probeGroup: 'cn_cu',
      ipVersion: 6,
      resolvedIp: '2408:871a:2100:186c:0:ff:b07e:3fbc',
      connectedIpKnown: true,
      success: true,
      rttAvgMs: 0.295,
    });

    // 4. SSL submit (domain only, no node_ids, no X-Idempotency-Key, 10 credits) + poll
    const sslSub = await adapter.submitCheck(
      { nowMs: 1765000000000 },
      {
        idempotencyKey: 'idem_ssl_1',
        checkType: 'tls_sni',
        targetHost: 'bt.cn',
        probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );
    expect(sslSub.externalTaskId).toBe('ssl:ssl-abc123');
    expect(sslSub.estimatedCredits).toBe(10);
    const sslCall = calls.find((c) => c.method === 'POST' && c.url.pathname.endsWith('/tasks/ssl'));
    expect(sslCall?.url.searchParams.get('node_ids')).toBeNull();
    expect(sslCall?.headers.get('X-Idempotency-Key')).toBeNull();
    const sslPoll = await adapter.pollResult({ nowMs: 1765000010000 }, sslSub.externalTaskId!);
    expect(sslPoll.status).toBe('completed');
    expect(sslPoll.actualCredits).toBe(10);
    expect(sslPoll.observations[0]).toMatchObject({
      probeCode: 'bt:ssl',
      probeGroup: 'other',
      success: true,
      rttAvgMs: 259,
      tlsCertSubject: '*.bt.cn',
      connectedIpKnown: false,
    });

    // 5. SSL rejects raw IP targetHost (per t.bt.cn spec)
    await expect(
      adapter.submitCheck(
        {},
        {
          idempotencyKey: 'idem_ssl_ip',
          checkType: 'tls_sni',
          targetHost: '1.1.1.1',
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE', providerType: 'bt_probe' });
  });

  it('handles t.bt.cn done=false in_progress, error_code 2001/1002/4041, and never leaks ?key= in errors or logs', async () => {
    const { logger, entries } = makeCollectingLogger();
    const secret = 'tbt_ultra_secret_query_key_777';

    // 1. done: false -> in_progress
    const pendingAdapter = new BtProbeAdapter({
      apiKey: secret,
      logger,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            error_code: 0,
            error: '',
            done: false,
            id: 'v2-pending-1',
            max_node: 2,
            list: [],
          }),
          { status: 200 },
        ),
    });
    const pendingRes = await pendingAdapter.pollResult({}, 'tcp:v2-pending-1');
    expect(pendingRes.status).toBe('in_progress');
    expect(pendingRes.retryAfterSec).toBe(10);

    // 2. 401 error_code 2001 -> PROVIDER_OUTAGE with scrubbed secret
    const authFailAdapter = new BtProbeAdapter({
      apiKey: secret,
      logger,
      fetchImpl: async (input) =>
        new Response(
          JSON.stringify({
            error_code: 2001,
            error: `授权标识无效或已失效: ${String(input)}`,
          }),
          { status: 401 },
        ),
    });
    let authErr: unknown;
    try {
      await authFailAdapter.getQuota({});
    } catch (e) {
      authErr = e;
    }
    expect(authErr).toBeInstanceOf(ProviderError);
    expect((authErr as ProviderError).code).toBe('PROVIDER_OUTAGE');
    expect((authErr as ProviderError).httpStatus).toBe(401);
    expect((authErr as ProviderError).message).not.toContain(secret);

    // 3. 400 error_code 1002 -> PROBE_UNAVAILABLE
    const badNodeAdapter = new BtProbeAdapter({
      apiKey: secret,
      logger,
      fetchImpl: async () =>
        new Response(JSON.stringify({ error_code: 1002, error: '节点无效或不可用' }), {
          status: 400,
        }),
    });
    await expect(
      badNodeAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'idem_bad_node',
          checkType: 'tcping',
          targetHost: '1.1.1.1',
          targetPort: 443,
          probeSelection: { probeCodes: ['999999'] },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE', providerType: 'bt_probe' });

    // 4. 404 error_code 4041 -> expired
    const expiredAdapter = new BtProbeAdapter({
      apiKey: secret,
      logger,
      fetchImpl: async () =>
        new Response(JSON.stringify({ error_code: 4041, error: '任务不存在或已过期' }), {
          status: 404,
        }),
    });
    const expRes = await expiredAdapter.pollResult({}, 'tcp:v2-expired-1');
    expect(expRes.status).toBe('expired');

    // Confirm zero secret leakage across all log entries
    expect(JSON.stringify(entries)).not.toContain(secret);
  });

  it('fetches province, city (area=city with nested citys), and oversea nodes cleanly without duplicates', async () => {
    const requestedUrls: string[] = [];
    const adapter = new BtProbeAdapter({
      apiKey: 'tbt_city_key',
      fetchImpl: async (input) => {
        const rawUrl = String(input);
        requestedUrls.push(rawUrl);
        const url = new URL(rawUrl);
        const area = url.searchParams.get('area');
        if (area === 'city') {
          return new Response(
            JSON.stringify({
              status: 0,
              msg: '获取成功',
              list: [
                {
                  id: 7,
                  node_name: '河北',
                  isp_name: '电信',
                  isp_code: 2,
                  citys: [
                    { id: 101805, node_name: '邢台市' },
                    { id: 101801, node_name: '石家庄市' },
                  ],
                },
                {
                  id: 1,
                  node_name: '北京',
                  isp_name: '电信',
                  isp_code: 2,
                  citys: [{ id: 101001, node_name: '北京市' }],
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (area === 'oversea') {
          return new Response(
            JSON.stringify({
              status: 0,
              msg: '获取成功',
              list: [{ id: -840, node_name: '美国', isp_name: '海外', isp_code: 7 }],
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            status: 0,
            msg: '获取成功',
            list: [
              { id: 1, node_name: '北京', isp_name: '电信', isp_code: 2 },
              { id: 7, node_name: '河北', isp_name: '电信', isp_code: 2 },
            ],
          }),
          { status: 200 },
        );
      },
    });

    const probes = await adapter.listProbes({});
    expect(requestedUrls.some((u) => u.includes('area=city'))).toBe(true);
    expect(requestedUrls.some((u) => u.includes('area=oversea'))).toBe(true);
    expect(probes.map((p) => p.probeCode)).toEqual(['1', '7', '101805', '101801', '101001', '-840']);
    expect(probes.find((p) => p.probeCode === '101805')).toMatchObject({
      probeCode: '101805',
      displayName: '河北 邢台市 电信',
      country: 'CN',
      region: '河北',
      city: '邢台市',
      isp: '电信',
      probeGroup: 'cn_ct',
      online: true,
    });
    // Direct municipality avoids duplicated prefix ("北京 北京市")
    expect(probes.find((p) => p.probeCode === '101001')).toMatchObject({
      probeCode: '101001',
      displayName: '北京市 电信',
      region: '北京',
      city: '北京市',
      isp: '电信',
      probeGroup: 'cn_ct',
    });
  });

  it('honors account-level config.selectedNodeIds with literal comma node_ids and zero /nodes calls', async () => {
    await applyInitialMigration(env.DB);
    const db = createDb(env.DB);
    const nowMs = Date.now();
    const accountId = `prov_bt_selected_${crypto.randomUUID()}`;
    const masterKey = 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=';
    const enc = await encryptSecret(
      masterKey,
      JSON.stringify({ apiKey: 'tbt_selected_city_key' }),
      providerAccountCredentialsAad(accountId),
    );

    await db.insert(providerAccounts).values({
      id: accountId,
      providerType: 'bt_probe',
      name: 'BT Selected Cities',
      enabled: 1,
      priority: 10,
      credentialsEncrypted: enc,
      configJson: JSON.stringify({
        baseUrl: 'https://t.bt.cn',
        selectedNodeIds: ['101805', '1', '101805'],
      }),
      capabilitiesJson: '{}',
      createdAt: nowMs,
      updatedAt: nowMs,
    });

    const row = await db.select().from(providerAccounts).all().then((r) => r.find((x) => x.id === accountId));
    expect(row).toBeDefined();

    const fetchedRawUrls: string[] = [];
    const adapter = await getProviderAdapter(row!, {
      db,
      masterKey,
      fetchImpl: async (input) => {
        const raw = String(input);
        fetchedRawUrls.push(raw);
        return new Response(
          JSON.stringify({ error_code: 0, error: '', data: { id: 'v2-city-1', max_node: 2 } }),
          { status: 200 },
        );
      },
    });

    const sub = await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'idem_selected_cities',
        checkType: 'tcping',
        targetHost: 'example.com',
        targetPort: 443,
        probeSelection: { groups: ['cn_ct', 'overseas'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );

    expect(sub.externalTaskId).toBe('tcp:v2-city-1');
    expect(fetchedRawUrls).toHaveLength(1);
    // Normalizes bare https://t.bt.cn -> https://t.bt.cn/api/v1/open-api and formats literal comma node_ids
    expect(fetchedRawUrls[0]).toContain('https://t.bt.cn/api/v1/open-api/tasks/tcp?');
    expect(fetchedRawUrls[0]).toContain('node_ids=101805,1&');
    expect(fetchedRawUrls[0]).not.toContain('%2C');
    expect(new URL(fetchedRawUrls[0]!).searchParams.get('node_ids')).toBe('101805,1');

    // Explicit task-level probeCodes still overrides defaultProbeCodes
    await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'idem_explicit_override',
        checkType: 'icmp_ping',
        targetHost: '1.1.1.1',
        probeSelection: { probeCodes: ['bt:7', '8'] },
        timeoutMs: 5000,
      },
    );
    expect(fetchedRawUrls[1]).toContain('node_ids=7,8&');
  });

  it('auto-refreshes /nodes when cachedProbes has stale non-numeric IDs or lacks a requested group', async () => {
    const seenUrls: string[] = [];
    const adapter = new BtProbeAdapter({
      apiKey: 'tbt_refresh_key',
      // Stale non-numeric D1 cache from an older build
      cachedProbes: [
        { probeCode: 'bt_sh_ct_1', probeGroup: 'cn_ct', online: true },
        { probeCode: 'bt:overseas:us', probeGroup: 'overseas', online: true },
      ],
      fetchImpl: async (input) => {
        const raw = String(input);
        seenUrls.push(raw);
        const url = new URL(raw);
        if (url.pathname.endsWith('/nodes') && url.searchParams.get('area') === 'oversea') {
          return new Response(
            JSON.stringify({
              status: 0,
              msg: '获取成功',
              list: [{ id: -840, node_name: '美国', isp_name: '海外', isp_code: 7 }],
            }),
            { status: 200 },
          );
        }
        if (url.pathname.endsWith('/nodes')) {
          return new Response(
            JSON.stringify({
              status: 0,
              msg: '获取成功',
              list: [{ id: 7, node_name: '河北', isp_name: '电信', isp_code: 2 }],
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({ error_code: 0, error: '', data: { id: 'v2-refreshed', max_node: 2 } }),
          { status: 200 },
        );
      },
    });

    const sub = await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'idem_stale_cache',
        checkType: 'tcping',
        targetHost: '1.1.1.1',
        targetPort: 443,
        probeSelection: { groups: ['cn_ct', 'overseas'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );

    expect(sub.externalTaskId).toBe('tcp:v2-refreshed');
    const submitUrl = seenUrls.find((u) => u.includes('/tasks/tcp'));
    expect(submitUrl).toBeDefined();
    expect(submitUrl).toContain('node_ids=7,-840&');
    expect(new URL(submitUrl!).searchParams.get('node_ids')).toBe('7,-840');
    // Lazy submit fallback does not need area=city
    expect(seenUrls.some((u) => u.includes('area=city'))).toBe(false);
  });

  it('normalizes http://t.bt.cn and /open-api baseUrl variants to https://t.bt.cn/api/v1/open-api', async () => {
    const seenUrls: string[] = [];
    const fetchStub: typeof fetch = async (input) => {
      seenUrls.push(String(input));
      return new Response(
        JSON.stringify({ status: 0, msg: 'ok', available_credits: 100 }),
        { status: 200 },
      );
    };

    for (const rawBase of [
      'http://t.bt.cn',
      'http://t.bt.cn/api/v1',
      'http://t.bt.cn/api/v1/open-api',
      'https://t.bt.cn/open-api',
      'https://t.bt.cn/api/open-api/',
    ]) {
      const adapter = new BtProbeAdapter({
        apiKey: 'tbt_norm_key',
        baseUrl: rawBase,
        fetchImpl: fetchStub,
      });
      await adapter.getQuota({});
    }

    expect(seenUrls).toHaveLength(5);
    for (const u of seenUrls) {
      expect(u.startsWith('https://t.bt.cn/api/v1/open-api/balance?')).toBe(true);
    }
  });
});
