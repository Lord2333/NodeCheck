import { NormalizedObservationSchema } from '@nodecheck/shared';
import { env } from 'cloudflare:workers';
import { eq } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import { createDb } from '../src/db/client';
import { providerAccounts } from '../src/db/schema';
import { classifyGlobalpingProbeGroup, GlobalpingAdapter } from '../src/providers/globalping';
import {
  CIRCUIT_BREAKER_COOLDOWN_MS,
  checkProviderBudgetAndCircuit,
  formatUtcDate,
  getProviderAdapter,
  nextUtcMidnightMs,
  providerAccountCredentialsAad,
  recordProviderError,
  recordProviderSuccess,
  registerProviderFactory,
  unregisterProviderFactory,
} from '../src/providers/registry';
import {
  isProviderError,
  ProviderError,
  ProviderErrorCodeValues,
  type ProbeProviderAdapter,
  type ProviderType,
} from '../src/providers/types';
import { encryptSecret } from '../src/security/crypto';
import { applyInitialMigration } from './helpers/migrate';

describe('ProviderError contract', () => {
  it('supports all 6 canonical error codes and redacts sensitive values from message and cause', () => {
    expect(ProviderErrorCodeValues).toEqual([
      'TARGET_UNREACHABLE',
      'PROBE_UNAVAILABLE',
      'PROVIDER_RATE_LIMITED',
      'PROVIDER_QUOTA_EXHAUSTED',
      'PROVIDER_OUTAGE',
      'SUBMIT_TIMEOUT_UNCERTAIN',
    ]);

    const err = new ProviderError(
      'PROVIDER_OUTAGE',
      'Upstream failed with Bearer super_secret_gp_token and https://api.example.com?api_key=leak123',
      {
        httpStatus: 502,
        retryAfterSec: 30,
        providerType: 'globalping',
        cause: {
          authorization: 'Bearer super_secret_gp_token',
          detail: 'failed',
        },
      },
    );

    expect(isProviderError(err)).toBe(true);
    expect(err.name).toBe('ProviderError');
    expect(err.code).toBe('PROVIDER_OUTAGE');
    expect(err.httpStatus).toBe(502);
    expect(err.retryAfterSec).toBe(30);
    expect(err.providerType).toBe('globalping');
    expect(err.message).not.toContain('super_secret_gp_token');
    expect(err.message).not.toContain('leak123');
    expect(JSON.stringify(err.cause)).not.toContain('super_secret_gp_token');
  });
});

describe('GlobalpingAdapter', () => {
  it('submits TCP ping with protocol=TCP and port, captures X-RateLimit-Remaining, and normalizes finished observations', async () => {
    let capturedBody: Record<string, unknown> | undefined;
    let capturedAuth: string | null = null;
    const fakeFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      if (url.endsWith('/v1/measurements') && init?.method === 'POST') {
        capturedAuth = headers.get('Authorization');
        capturedBody = JSON.parse(String(init.body));
        return new Response(JSON.stringify({ id: 'gp_m1', probesCount: 2 }), {
          status: 202,
          headers: { 'X-RateLimit-Remaining': '498' },
        });
      }
      return new Response(
        JSON.stringify({
          id: 'gp_m1',
          type: 'ping',
          status: 'finished',
          results: [
            {
              probe: { country: 'US', city: 'New York', network: 'DigitalOcean', asn: 14061 },
              result: {
                status: 'finished',
                resolvedAddress: '203.0.113.10',
                stats: { min: 12, avg: 15, max: 20, loss: 0, total: 3, rcv: 3 },
              },
            },
          ],
        }),
        { status: 200 },
      );
    };

    const adapter = new GlobalpingAdapter({ token: 'gp_tok', fetchImpl: fakeFetch });
    expect(adapter.type).toBe('globalping');
    expect(adapter.getCapabilities()).toMatchObject({
      supportsTcpPing: true,
      supportsIcmpPing: true,
      supportsDns: true,
      supportsCustomSniTls: false,
      billingModel: 'free_rate_limited',
    });

    const sub = await adapter.submitCheck(
      { signal: AbortSignal.timeout(5000) },
      {
        idempotencyKey: 'k1',
        checkType: 'tcping',
        targetHost: 'node.example.com',
        targetPort: 443,
        probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );
    expect(capturedAuth).toBe('Bearer gp_tok');
    expect(capturedBody).toMatchObject({
      type: 'ping',
      target: 'node.example.com',
      measurementOptions: { protocol: 'TCP', port: 443 },
    });
    expect(sub).toMatchObject({
      mode: 'async',
      externalTaskId: 'gp_m1',
      rateLimitRemaining: 498,
      estimatedCredits: 2,
    });

    const polled = await adapter.pollResult({ signal: AbortSignal.timeout(5000) }, 'gp_m1');
    expect(polled.status).toBe('completed');
    expect(polled.observations[0]).toMatchObject({
      probeGroup: 'overseas',
      resolvedIp: '203.0.113.10',
      ipVersion: 4,
      connectedIpKnown: true,
      success: true,
      lossPct: 0,
      rttMinMs: 12,
      rttAvgMs: 15,
      rttMaxMs: 20,
      errorClass: 'none',
    });
  });

  it('omits Authorization header when unauthenticated and supports ICMP ping with IPv6', async () => {
    let capturedAuth: string | null = 'unset';
    let capturedBody: Record<string, unknown> | undefined;

    const fakeFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/v1/measurements') && init?.method === 'POST') {
        capturedAuth = new Headers(init.headers).get('Authorization');
        capturedBody = JSON.parse(String(init.body));
        return new Response(JSON.stringify({ id: 'gp_icmp_1', probesCount: 1 }), { status: 202 });
      }
      return new Response(
        JSON.stringify({
          id: 'gp_icmp_1',
          type: 'ping',
          status: 'finished',
          results: [
            {
              probe: { country: 'DE', city: 'Frankfurt', network: 'Hetzner', asn: 24940 },
              result: {
                status: 'finished',
                resolvedAddress: '2001:db8::1',
                stats: { min: 4.1, avg: 5.2, max: 6.3, loss: 0, total: 3, rcv: 3 },
              },
            },
          ],
        }),
        { status: 200 },
      );
    };

    const adapter = new GlobalpingAdapter({ fetchImpl: fakeFetch });
    const sub = await adapter.submitCheck(
      { signal: AbortSignal.timeout(5000) },
      {
        idempotencyKey: 'k-icmp',
        checkType: 'icmp_ping',
        targetHost: 'v6.example.com',
        ipVersion: 6,
        probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );

    expect(capturedAuth).toBeNull();
    expect(capturedBody).toMatchObject({
      type: 'ping',
      target: 'v6.example.com',
      measurementOptions: { protocol: 'ICMP', ipVersion: 6 },
    });
    expect(sub.externalTaskId).toBe('gp_icmp_1');

    const polled = await adapter.pollResult({}, 'gp_icmp_1');
    expect(polled.status).toBe('completed');
    expect(polled.observations[0]).toMatchObject({
      probeGroup: 'overseas',
      resolvedIp: '2001:db8::1',
      ipVersion: 6,
      success: true,
      rttAvgMs: 5.2,
      errorClass: 'none',
    });
  });

  it('supports DNS checks and normalizes NOERROR answers vs NXDOMAIN failure', async () => {
    let capturedBody: Record<string, unknown> | undefined;
    const fakeFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith('/v1/measurements') && init?.method === 'POST') {
        capturedBody = JSON.parse(String(init.body));
        return new Response(JSON.stringify({ id: 'gp_dns_1', probesCount: 2 }), { status: 202 });
      }
      return new Response(
        JSON.stringify({
          id: 'gp_dns_1',
          type: 'dns',
          status: 'finished',
          results: [
            {
              probe: { country: 'JP', city: 'Tokyo', network: 'Vultr', asn: 20473 },
              result: {
                status: 'finished',
                statusCode: 0,
                statusCodeName: 'NOERROR',
                timings: { total: 19 },
                answers: [
                  {
                    name: 'node.example.com',
                    type: 'A',
                    ttl: 120,
                    class: 'IN',
                    value: '198.51.100.42',
                  },
                ],
              },
            },
            {
              probe: { country: 'CN', city: 'Shanghai', network: 'Chinanet', asn: 4134 },
              result: {
                status: 'finished',
                statusCode: 3,
                statusCodeName: 'NXDOMAIN',
                timings: { total: 42 },
                answers: [],
              },
            },
          ],
        }),
        { status: 200 },
      );
    };

    const adapter = new GlobalpingAdapter({ fetchImpl: fakeFetch });
    await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'k-dns',
        checkType: 'dns',
        targetHost: 'node.example.com',
        probeSelection: { groups: ['overseas', 'cn_ct'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );
    expect(capturedBody).toMatchObject({
      type: 'dns',
      target: 'node.example.com',
    });

    const polled = await adapter.pollResult({}, 'gp_dns_1');
    expect(polled.status).toBe('completed');
    expect(polled.observations).toHaveLength(2);
    expect(polled.observations[0]).toMatchObject({
      probeGroup: 'overseas',
      resolvedIp: '198.51.100.42',
      ipVersion: 4,
      success: true,
      rttAvgMs: 19,
      errorClass: 'none',
    });
    expect(polled.observations[1]).toMatchObject({
      probeGroup: 'cn_ct',
      resolvedIp: null,
      success: false,
      errorClass: 'target_unreachable',
    });
  });

  it('explicitly rejects unsupported tls_sni and tcping without a valid port without calling fetch', async () => {
    let called = false;
    const adapter = new GlobalpingAdapter({
      fetchImpl: async () => {
        called = true;
        return new Response('{}', { status: 200 });
      },
    });

    await expect(
      adapter.submitCheck(
        {},
        {
          idempotencyKey: 'k-tls',
          checkType: 'tls_sni',
          targetHost: 'node.example.com',
          targetPort: 443,
          targetSni: 'sni.example.com',
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE' });

    await expect(
      adapter.submitCheck(
        {},
        {
          idempotencyKey: 'k-noport',
          checkType: 'tcping',
          targetHost: 'node.example.com',
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE' });

    expect(called).toBe(false);
  });

  it('classifies CN 3-ISP probes (cn_ct, cn_cu, cn_cm), unknown CN (other), and overseas probes', () => {
    expect(classifyGlobalpingProbeGroup({ country: 'CN', asn: 4134, network: 'Chinanet' })).toBe(
      'cn_ct',
    );
    expect(
      classifyGlobalpingProbeGroup({ country: 'CN', asn: 4809, network: 'China Telecom Next' }),
    ).toBe('cn_ct');
    expect(
      classifyGlobalpingProbeGroup({ country: 'CN', asn: 999999, network: 'China Telecom Beijing' }),
    ).toBe('cn_ct');

    expect(classifyGlobalpingProbeGroup({ country: 'CN', asn: 4837, network: 'CHINA169' })).toBe(
      'cn_cu',
    );
    expect(
      classifyGlobalpingProbeGroup({ country: 'CN', asn: 9929, network: 'China Unicom Industrial' }),
    ).toBe('cn_cu');
    expect(
      classifyGlobalpingProbeGroup({ country: 'CN', asn: 999998, network: 'China Unicom Hebei' }),
    ).toBe('cn_cu');

    expect(classifyGlobalpingProbeGroup({ country: 'CN', asn: 9808, network: 'CMNET' })).toBe(
      'cn_cm',
    );
    expect(
      classifyGlobalpingProbeGroup({ country: 'CN', asn: 56040, network: 'Guangdong Mobile' }),
    ).toBe('cn_cm');
    expect(
      classifyGlobalpingProbeGroup({ country: 'CN', asn: 999997, network: 'China Mobile Group' }),
    ).toBe('cn_cm');

    expect(
      classifyGlobalpingProbeGroup({ country: 'CN', asn: 45102, network: 'Alibaba (US) Technology' }),
    ).toBe('other');
    expect(classifyGlobalpingProbeGroup({ country: 'US', asn: 14061, network: 'DigitalOcean' })).toBe(
      'overseas',
    );
    expect(classifyGlobalpingProbeGroup({ country: 'HK', asn: 45102, network: 'Alibaba HK' })).toBe(
      'overseas',
    );
  });

  it('handles in-progress measurements, 404 expired measurements, and failed/offline/timeout probe results', async () => {
    let callCount = 0;
    const adapter = new GlobalpingAdapter({
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.endsWith('/measurements/gp_prog')) {
          callCount += 1;
          return new Response(
            JSON.stringify({
              id: 'gp_prog',
              type: 'ping',
              status: 'in-progress',
              results: [
                {
                  probe: { country: 'US', city: 'LA', network: 'Cloudflare', asn: 13335 },
                  result: { status: 'in-progress' },
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.endsWith('/measurements/gp_expired')) {
          return new Response(JSON.stringify({ error: { type: 'not_found' } }), { status: 404 });
        }
        return new Response(
          JSON.stringify({
            id: 'gp_mixed',
            type: 'ping',
            status: 'finished',
            results: [
              {
                probe: { country: 'CN', city: 'Guangzhou', network: 'Chinanet', asn: 4134 },
                result: {
                  status: 'finished',
                  resolvedAddress: '203.0.113.20',
                  stats: { min: null, avg: null, max: null, loss: 100, total: 3, rcv: 0 },
                },
              },
              {
                probe: { country: 'CN', city: 'Beijing', network: 'China Unicom', asn: 4837 },
                result: {
                  status: 'failed',
                  rawOutput: 'Connection timed out while connecting to target',
                },
              },
              {
                probe: { country: 'CN', city: 'Shanghai', network: 'China Mobile', asn: 9808 },
                result: {
                  status: 'offline',
                  rawOutput: 'Probe disconnected before returning result',
                },
              },
            ],
          }),
          { status: 200 },
        );
      },
    });

    const inProgress = await adapter.pollResult({}, 'gp_prog');
    expect(callCount).toBe(1);
    expect(inProgress.status).toBe('in_progress');
    expect(inProgress.observations).toEqual([]);

    const expired = await adapter.pollResult({}, 'gp_expired');
    expect(expired).toEqual({ status: 'expired', observations: [] });

    const mixed = await adapter.pollResult({}, 'gp_mixed');
    expect(mixed.status).toBe('completed');
    expect(mixed.observations).toHaveLength(3);
    expect(mixed.observations[0]).toMatchObject({
      probeGroup: 'cn_ct',
      success: false,
      lossPct: 100,
      errorClass: 'target_unreachable',
    });
    expect(mixed.observations[1]).toMatchObject({
      probeGroup: 'cn_cu',
      success: false,
      errorClass: 'timeout',
    });
    expect(mixed.observations[2]).toMatchObject({
      probeGroup: 'cn_cm',
      success: false,
      errorClass: 'probe_error',
    });
  });

  it('fetches probe catalog via GET /v1/probes and quota via GET /v1/limits', async () => {
    const adapter = new GlobalpingAdapter({
      token: 'gp_secret_token',
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.endsWith('/v1/probes')) {
          return new Response(
            JSON.stringify([
              {
                version: '0.30.0',
                location: {
                  continent: 'AS',
                  region: 'Eastern Asia',
                  country: 'CN',
                  state: 'GD',
                  city: 'Shenzhen',
                  asn: 4134,
                  network: 'Chinanet',
                },
                tags: [],
                resolvers: ['223.5.5.5'],
              },
              {
                version: '0.30.0',
                location: {
                  continent: 'AS',
                  region: 'Eastern Asia',
                  country: 'CN',
                  state: 'GD',
                  city: 'Shenzhen',
                  asn: 4134,
                  network: 'Chinanet',
                },
                tags: ['ipv6'],
                resolvers: ['2400:3200::1'],
              },
              {
                version: '0.30.0',
                location: {
                  continent: 'NA',
                  region: 'Northern America',
                  country: 'US',
                  state: 'CA',
                  city: 'San Jose',
                  asn: 13335,
                  network: 'Cloudflare',
                },
                tags: [],
                resolvers: ['1.1.1.1'],
              },
            ]),
            { status: 200 },
          );
        }
        if (url.endsWith('/v1/limits')) {
          return new Response(
            JSON.stringify({
              rateLimit: {
                measurements: {
                  create: {
                    type: 'user',
                    limit: 500,
                    remaining: 485,
                    reset: 1800,
                  },
                },
              },
              credits: {
                remaining: 1200,
              },
            }),
            { status: 200 },
          );
        }
        return new Response('not found', { status: 404 });
      },
    });

    const probes = await adapter.listProbes({ nowMs: 1765000000000 });
    expect(probes).toHaveLength(3);
    expect(probes[0]).toMatchObject({
      country: 'CN',
      region: 'GD',
      isp: 'Chinanet',
      probeGroup: 'cn_ct',
      supportsIpv6: false,
      online: true,
    });
    expect(probes[1]).toMatchObject({
      probeGroup: 'cn_ct',
      supportsIpv6: true,
    });
    // Duplicate city+ASN probes get distinct probeCode identifiers for PK safety
    expect(probes[0]?.probeCode).not.toBe(probes[1]?.probeCode);
    expect(probes[2]).toMatchObject({
      country: 'US',
      probeGroup: 'overseas',
    });

    const quota = await adapter.getQuota({ nowMs: 1765000000000 });
    expect(quota).toMatchObject({
      billingModel: 'free_rate_limited',
      remainingCredits: 1200,
      rateLimitLimit: 500,
      rateLimitRemaining: 485,
      rateLimitResetSec: 1800,
      authenticated: true,
      syncedAt: 1765000000000,
    });
  });

  it('maps HTTP 429 to PROVIDER_RATE_LIMITED with retryAfterSec', async () => {
    const adapter = new GlobalpingAdapter({
      fetchImpl: async () =>
        new Response('rate limit', { status: 429, headers: { 'Retry-After': '45' } }),
    });
    await expect(
      adapter.submitCheck(
        { signal: AbortSignal.timeout(5000) },
        {
          idempotencyKey: 'k2',
          checkType: 'icmp_ping',
          targetHost: '203.0.113.10',
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({
      code: 'PROVIDER_RATE_LIMITED',
      retryAfterSec: 45,
      httpStatus: 429,
    });

    const resetHeaderAdapter = new GlobalpingAdapter({
      fetchImpl: async () =>
        new Response('rate limit', { status: 429, headers: { 'X-RateLimit-Reset': '120' } }),
    });
    await expect(
      resetHeaderAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'k2-reset',
          checkType: 'icmp_ping',
          targetHost: '203.0.113.10',
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({
      code: 'PROVIDER_RATE_LIMITED',
      retryAfterSec: 120,
      httpStatus: 429,
    });
  });

  it('maps 5xx to PROVIDER_OUTAGE, 422 no_probes_found to PROBE_UNAVAILABLE, and submit AbortError to SUBMIT_TIMEOUT_UNCERTAIN', async () => {
    const outageAdapter = new GlobalpingAdapter({
      token: 'secret_gp_token_abc',
      fetchImpl: async () =>
        new Response('upstream error for Bearer secret_gp_token_abc', { status: 503 }),
    });

    let caughtOutage: unknown;
    try {
      await outageAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'k-503',
          checkType: 'icmp_ping',
          targetHost: '203.0.113.10',
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      );
    } catch (err) {
      caughtOutage = err;
    }
    expect(isProviderError(caughtOutage)).toBe(true);
    expect(caughtOutage).toMatchObject({ code: 'PROVIDER_OUTAGE', httpStatus: 503 });
    expect((caughtOutage as Error).message).not.toContain('secret_gp_token_abc');

    // Bare token echoed inside a thrown Error cause is also stripped recursively
    const leakThrowAdapter = new GlobalpingAdapter({
      token: 'bare_secret_xyz_999',
      fetchImpl: async () => {
        throw new Error('network failed for bare_secret_xyz_999');
      },
    });
    let caughtNet: unknown;
    try {
      await leakThrowAdapter.listProbes({});
    } catch (err) {
      caughtNet = err;
    }
    expect(isProviderError(caughtNet)).toBe(true);
    expect(caughtNet).toMatchObject({ code: 'PROVIDER_OUTAGE' });
    expect((caughtNet as Error).message).not.toContain('bare_secret_xyz_999');
    expect(JSON.stringify((caughtNet as Error).cause)).not.toContain('bare_secret_xyz_999');

    const noProbeAdapter = new GlobalpingAdapter({
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            error: { type: 'no_probes_found', message: 'No suitable probes found' },
          }),
          { status: 422 },
        ),
    });
    await expect(
      noProbeAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'k-422',
          checkType: 'tcping',
          targetHost: 'node.example.com',
          targetPort: 443,
          probeSelection: { groups: ['cn_cm'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE', httpStatus: 422 });

    const abortAdapter = new GlobalpingAdapter({
      fetchImpl: async () => {
        const abortErr = new Error('The operation was aborted');
        abortErr.name = 'AbortError';
        throw abortErr;
      },
    });
    await expect(
      abortAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'k-abort',
          checkType: 'tcping',
          targetHost: 'node.example.com',
          targetPort: 443,
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 1000,
        },
      ),
    ).rejects.toMatchObject({ code: 'SUBMIT_TIMEOUT_UNCERTAIN' });

    // Abort during pollResult is a transient upstream outage, not submit uncertainty
    await expect(abortAdapter.pollResult({}, 'gp_m1')).rejects.toMatchObject({
      code: 'PROVIDER_OUTAGE',
    });
  });

  it('produces NormalizedObservationSchema-valid records and deduplicates identical probe locations', async () => {
    const adapter = new GlobalpingAdapter({
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            id: 'gp_dup',
            type: 'ping',
            status: 'finished',
            results: [
              {
                probe: { country: 'US', city: 'New York', network: 'DigitalOcean', asn: 14061 },
                result: {
                  status: 'finished',
                  resolvedAddress: '203.0.113.10',
                  stats: { min: 10, avg: 12, max: 14, loss: 0, total: 3, rcv: 3 },
                },
              },
              {
                probe: { country: 'US', city: 'New York', network: 'DigitalOcean', asn: 14061 },
                result: {
                  status: 'finished',
                  resolvedAddress: '203.0.113.10',
                  stats: { min: -1, avg: 18, max: 22, loss: 0, total: 3, rcv: 3 },
                },
              },
            ],
          }),
          { status: 200 },
        ),
    });

    const polled = await adapter.pollResult({ nowMs: 1765000000000 }, 'gp_dup');
    expect(polled.observations).toHaveLength(2);
    expect(polled.observations[0]?.probeCode).not.toBe(polled.observations[1]?.probeCode);
    expect(polled.observations[1]?.rttMinMs).toBeNull();
    for (const obs of polled.observations) {
      expect(() => NormalizedObservationSchema.parse(obs)).not.toThrow();
    }
  });

  it('targets CN 3-ISP probes via Globalping magic ISP filters rather than single backbone ASNs', async () => {
    let capturedBody: Record<string, unknown> | undefined;
    const adapter = new GlobalpingAdapter({
      fetchImpl: async (_input, init) => {
        capturedBody = JSON.parse(String(init?.body));
        return new Response(JSON.stringify({ id: 'gp_cn_isp', probesCount: 6 }), { status: 202 });
      },
    });

    await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'k-cn-isps',
        checkType: 'tcping',
        targetHost: 'node.example.com',
        targetPort: 443,
        probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm'], limitPerGroup: 2 },
        timeoutMs: 5000,
      },
    );

    expect(capturedBody?.locations).toEqual([
      { magic: 'CN+China Telecom', limit: 2 },
      { magic: 'CN+China Unicom', limit: 2 },
      { magic: 'CN+China Mobile', limit: 2 },
    ]);
  });

  it('omits measurementOptions.ipVersion on DNS measurements while selecting AAAA for IPv6', async () => {
    let capturedBody: Record<string, unknown> | undefined;
    const adapter = new GlobalpingAdapter({
      fetchImpl: async (_input, init) => {
        capturedBody = JSON.parse(String(init?.body));
        return new Response(JSON.stringify({ id: 'gp_dns_v6', probesCount: 1 }), { status: 202 });
      },
    });

    await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'k-dns-v6',
        checkType: 'dns',
        targetHost: 'v6.example.com',
        ipVersion: 6,
        probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );

    expect(capturedBody).toMatchObject({
      type: 'dns',
      target: 'v6.example.com',
      measurementOptions: { query: { type: 'AAAA' } },
    });
    expect(capturedBody?.measurementOptions).not.toHaveProperty('ipVersion');
  });

  it('enforces submit timeout across response-body reading and maps submit body aborts to SUBMIT_TIMEOUT_UNCERTAIN', async () => {
    const hangingBodyAdapter = new GlobalpingAdapter({
      fetchImpl: async () =>
        new Response(
          new ReadableStream({
            start() {
              // Never closes or enqueues so timeoutMs must abort body reading.
            },
          }),
          { status: 202, headers: { 'Content-Type': 'application/json' } },
        ),
    });

    await expect(
      hangingBodyAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'k-body-timeout',
          checkType: 'tcping',
          targetHost: 'node.example.com',
          targetPort: 443,
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 30,
        },
      ),
    ).rejects.toMatchObject({ code: 'SUBMIT_TIMEOUT_UNCERTAIN', httpStatus: 202 });

    const abortStreamAdapter = new GlobalpingAdapter({
      fetchImpl: async () =>
        new Response(
          new ReadableStream({
            pull(controller) {
              const err = new Error('body stream aborted');
              err.name = 'AbortError';
              controller.error(err);
            },
          }),
          { status: 202, headers: { 'Content-Type': 'application/json' } },
        ),
    });

    await expect(
      abortStreamAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'k-body-abort',
          checkType: 'tcping',
          targetHost: 'node.example.com',
          targetPort: 443,
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'SUBMIT_TIMEOUT_UNCERTAIN', httpStatus: 202 });

    // Body abort during pollResult maps to PROVIDER_OUTAGE (not submit uncertainty)
    await expect(abortStreamAdapter.pollResult({}, 'gp_m1')).rejects.toMatchObject({
      code: 'PROVIDER_OUTAGE',
      httpStatus: 202,
    });
  });

  it('rejects redirects (maxRedirects: 0), private-IP baseUrl, oversized responses, and invalid token header chars (C2)', async () => {
    let fetchCalled = false;
    const privateAdapter = new GlobalpingAdapter({
      baseUrl: 'http://127.0.0.1:8080/v1',
      fetchImpl: async () => {
        fetchCalled = true;
        return new Response('{}', { status: 200 });
      },
    });
    await expect(privateAdapter.getQuota({})).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE' });
    expect(fetchCalled).toBe(false);

    const redirectAdapter = new GlobalpingAdapter({
      token: 'secret_gp_redirect_tok',
      fetchImpl: async (_input, init) => {
        expect(init?.redirect).toBe('manual');
        return new Response(null, {
          status: 302,
          headers: { Location: 'http://169.254.169.254/latest/meta-data/' },
        });
      },
    });
    await expect(
      redirectAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'k-redir',
          checkType: 'tcping',
          targetHost: 'node.example.com',
          targetPort: 443,
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE' });

    const oversizedAdapter = new GlobalpingAdapter({
      fetchImpl: async () =>
        new Response('x'.repeat(600 * 1024), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    });
    await expect(oversizedAdapter.getQuota({})).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE' });

    const badToken = 'gp_secret_tok\r\nX-Injected: evil';
    const invalidHeaderAdapter = new GlobalpingAdapter({
      token: badToken,
      fetchImpl: async () => new Response('{}', { status: 200 }),
    });
    let headerErr: unknown;
    try {
      await invalidHeaderAdapter.getQuota({});
    } catch (err) {
      headerErr = err;
    }
    expect(headerErr).toMatchObject({ code: 'PROVIDER_OUTAGE' });
    expect((headerErr as Error).message).not.toContain('gp_secret_tok');
    expect((headerErr as Error).message).not.toContain('X-Injected');
  });

  it('rejects non-object or malformed JSON payloads in pollResult and getQuota with PROVIDER_OUTAGE', async () => {
    for (const payload of ['null', '"ok"', '[]', '{}']) {
      const adapter = new GlobalpingAdapter({
        token: 'gp_tok',
        fetchImpl: async () =>
          new Response(payload, {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
      });

      await expect(adapter.pollResult({}, 'gp_bad')).rejects.toMatchObject({
        code: 'PROVIDER_OUTAGE',
        httpStatus: 200,
      });
      await expect(adapter.getQuota({})).rejects.toMatchObject({
        code: 'PROVIDER_OUTAGE',
        httpStatus: 200,
      });
    }
  });

  it('classifies HTTP 400/422 using error.params and word-bounded target matching without false positives', async () => {
    const targetParam400 = new GlobalpingAdapter({
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            error: {
              type: 'validation_error',
              message: 'Parameter validation failed.',
              params: {
                target: '"target" must be a valid domain name or IP address',
              },
            },
          }),
          { status: 400 },
        ),
    });
    await expect(
      targetParam400.submitCheck(
        {},
        {
          idempotencyKey: 'k-400-target',
          checkType: 'icmp_ping',
          targetHost: 'bad host',
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'TARGET_UNREACHABLE', httpStatus: 400 });

    const locationParam400 = new GlobalpingAdapter({
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            error: {
              type: 'validation_error',
              message: 'Parameter validation failed.',
              params: {
                locations: 'multiple invalid location descriptions were skipped',
              },
            },
          }),
          { status: 400 },
        ),
    });
    await expect(
      locationParam400.submitCheck(
        {},
        {
          idempotencyKey: 'k-400-loc',
          checkType: 'icmp_ping',
          targetHost: '203.0.113.10',
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE', httpStatus: 400 });

    // Substring "ip" inside "multiple", "description", "skipped" must NOT trigger TARGET_UNREACHABLE
    const falsePositive422 = new GlobalpingAdapter({
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            error: {
              type: 'validation_error',
              message: 'multiple descriptions were skipped for probe selection',
            },
          }),
          { status: 422 },
        ),
    });
    await expect(
      falsePositive422.submitCheck(
        {},
        {
          idempotencyKey: 'k-422-fp',
          checkType: 'icmp_ping',
          targetHost: '203.0.113.10',
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE', httpStatus: 422 });

    // Standalone word "IP" without params still classifies as TARGET_UNREACHABLE
    const standaloneIp422 = new GlobalpingAdapter({
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            error: {
              type: 'validation_error',
              message: 'Invalid IP address provided',
            },
          }),
          { status: 422 },
        ),
    });
    await expect(
      standaloneIp422.submitCheck(
        {},
        {
          idempotencyKey: 'k-422-ip',
          checkType: 'icmp_ping',
          targetHost: '999.999.999.999',
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 5000,
        },
      ),
    ).rejects.toMatchObject({ code: 'TARGET_UNREACHABLE', httpStatus: 422 });
  });
});

describe('Provider registry and D1 circuit/budget guards', () => {
  async function seedProviderAccount(overrides: Partial<typeof providerAccounts.$inferInsert> = {}) {
    await applyInitialMigration(env.DB);
    const db = createDb(env.DB);
    const now = Date.UTC(2026, 11, 7, 10, 0, 0);
    const id = overrides.id ?? `prov_${crypto.randomUUID()}`;
    const row: typeof providerAccounts.$inferInsert = {
      id,
      providerType: 'globalping',
      name: 'Globalping Free',
      enabled: 1,
      priority: 10,
      credentialsEncrypted: null,
      configJson: JSON.stringify({}),
      capabilitiesJson: JSON.stringify({ billingModel: 'free_rate_limited' }),
      dailyBudgetCredits: null,
      usedTodayCredits: 0,
      usedTodayDate: formatUtcDate(now),
      pauseReason: null,
      pausedUntil: null,
      consecutiveApiErrors: 0,
      lastQuotaJson: null,
      lastQuotaSyncedAt: null,
      createdAt: now,
      updatedAt: now,
      ...overrides,
    };
    await db.insert(providerAccounts).values(row);
    const inserted = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, id))
      .get();
    return { db, account: inserted!, now };
  }

  it('resolves GlobalpingAdapter by decrypting credentials with record-scoped AAD and supports factory extensibility', async () => {
    const accountId = `prov_gp_${crypto.randomUUID()}`;
    const encrypted = await encryptSecret(
      env.APP_MASTER_KEY,
      JSON.stringify({ token: 'gp_decrypted_tok' }),
      providerAccountCredentialsAad(accountId),
    );
    const { account } = await seedProviderAccount({
      id: accountId,
      credentialsEncrypted: encrypted,
      configJson: JSON.stringify({ baseUrl: 'https://gp.custom.example/v1' }),
    });

    let seenUrl = '';
    let seenAuth: string | null = null;
    const adapter = await getProviderAdapter(account, {
      masterKey: env.APP_MASTER_KEY,
      fetchImpl: async (input, init) => {
        seenUrl = String(input);
        seenAuth = new Headers(init?.headers).get('Authorization');
        return new Response(JSON.stringify([]), { status: 200 });
      },
    });

    expect(adapter.type).toBe('globalping');
    await adapter.listProbes({});
    expect(seenUrl).toBe('https://gp.custom.example/v1/probes');
    expect(seenAuth).toBe('Bearer gp_decrypted_tok');

    // Missing masterKey with encrypted credentials fails cleanly
    await expect(getProviderAdapter(account, {})).rejects.toMatchObject({
      code: 'PROVIDER_OUTAGE',
    });

    // Unregistered provider type throws PROBE_UNAVAILABLE
    await expect(
      getProviderAdapter(
        { ...account, providerType: 'unknown_provider' as ProviderType },
        { decryptedCredentials: null },
      ),
    ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE' });

    // Custom factory registration works cleanly for downstream tasks (bt_probe / self_hosted / tcptest)
    const stubAdapter: ProbeProviderAdapter = {
      type: 'bt_probe',
      getCapabilities: () => ({
        supportsTcpPing: true,
        supportsIcmpPing: true,
        supportsDns: true,
        supportsCustomSniTls: false,
        supportsIpv6: false,
        returnsConnectedIp: true,
        supportsIdempotencyKey: false,
        billingModel: 'per_probe_credit',
        resultTtlSec: 1800,
        recommendedMinPollSec: 10,
      }),
      listProbes: async () => [],
      getQuota: async () => null,
      submitCheck: async () => ({ mode: 'async', externalTaskId: 'bt_1' }),
      pollResult: async () => ({ status: 'completed', observations: [] }),
    };
    registerProviderFactory('bt_probe', () => stubAdapter);
    try {
      const resolvedBt = await getProviderAdapter(
        { ...account, providerType: 'bt_probe' },
        { decryptedCredentials: null },
      );
      expect(resolvedBt.type).toBe('bt_probe');
    } finally {
      unregisterProviderFactory('bt_probe');
    }
  });

  it('trips circuit_open after 5 consecutive API errors, allows half-open after 15m, and resets on success', async () => {
    const { db, account, now } = await seedProviderAccount();

    // Non-outage target/probe errors do not trip circuit breaker
    await recordProviderError(db, account.id, 'TARGET_UNREACHABLE', now);
    await recordProviderError(db, account.id, 'PROBE_UNAVAILABLE', now + 1000);
    let current = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, account.id))
      .get();
    expect(current?.consecutiveApiErrors).toBe(0);
    expect(current?.pauseReason).toBeNull();

    // 4 consecutive API errors keep provider allowed
    for (let i = 0; i < 4; i += 1) {
      await recordProviderError(db, account.id, 'PROVIDER_OUTAGE', now + i * 1000);
    }
    expect(await checkProviderBudgetAndCircuit(db, account.id, now + 5000)).toMatchObject({
      allowed: true,
      halfOpen: false,
    });

    // 5th consecutive error opens circuit for 15 minutes
    const fifthAt = now + 10_000;
    await recordProviderError(db, account.id, 'SUBMIT_TIMEOUT_UNCERTAIN', fifthAt);
    const expectedUntil = fifthAt + CIRCUIT_BREAKER_COOLDOWN_MS;

    current = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, account.id))
      .get();
    expect(current?.consecutiveApiErrors).toBe(5);
    expect(current?.pauseReason).toBe('circuit_open');
    expect(current?.pausedUntil).toBe(expectedUntil);

    // Blocked during cooldown
    expect(
      await checkProviderBudgetAndCircuit(db, account.id, expectedUntil - 1000),
    ).toMatchObject({
      allowed: false,
      reason: 'circuit_open',
      pausedUntil: expectedUntil,
    });

    // Allowed as half-open at cooldown expiry
    expect(await checkProviderBudgetAndCircuit(db, account.id, expectedUntil)).toMatchObject({
      allowed: true,
      halfOpen: true,
    });

    // Failure during half-open re-opens circuit for another 15 minutes
    await recordProviderError(db, account.id, 'PROVIDER_OUTAGE', expectedUntil);
    const reopenedUntil = expectedUntil + CIRCUIT_BREAKER_COOLDOWN_MS;
    expect(
      await checkProviderBudgetAndCircuit(db, account.id, expectedUntil + 1000),
    ).toMatchObject({
      allowed: false,
      reason: 'circuit_open',
      pausedUntil: reopenedUntil,
    });

    // Half-open succeeds -> clears pause and resets consecutiveApiErrors
    expect(await checkProviderBudgetAndCircuit(db, account.id, reopenedUntil)).toMatchObject({
      allowed: true,
      halfOpen: true,
    });
    await recordProviderSuccess(db, account.id, reopenedUntil + 100, 1);

    current = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, account.id))
      .get();
    expect(current?.consecutiveApiErrors).toBe(0);
    expect(current?.pauseReason).toBeNull();
    expect(current?.pausedUntil).toBeNull();
    expect(current?.usedTodayCredits).toBe(1);
    expect(await checkProviderBudgetAndCircuit(db, account.id, reopenedUntil + 200)).toMatchObject({
      allowed: true,
      halfOpen: false,
    });
  });

  it('enforces daily_budget_credits pause until next UTC midnight and auto-resets on UTC rollover', async () => {
    const day1 = Date.UTC(2026, 11, 7, 15, 30, 0);
    const expectedMidnight = nextUtcMidnightMs(day1);
    const { db, account } = await seedProviderAccount({
      dailyBudgetCredits: 10,
      usedTodayCredits: 0,
      usedTodayDate: formatUtcDate(day1),
    });

    await recordProviderSuccess(db, account.id, day1, 6);
    expect(await checkProviderBudgetAndCircuit(db, account.id, day1 + 1000)).toMatchObject({
      allowed: true,
    });

    // Reaching daily budget trips pause_reason = 'daily_budget' until next UTC midnight
    await recordProviderSuccess(db, account.id, day1 + 2000, 4);
    let current = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, account.id))
      .get();
    expect(current?.usedTodayCredits).toBe(10);
    expect(current?.pauseReason).toBe('daily_budget');
    expect(current?.pausedUntil).toBe(expectedMidnight);

    expect(
      await checkProviderBudgetAndCircuit(db, account.id, expectedMidnight - 1000),
    ).toMatchObject({
      allowed: false,
      reason: 'daily_budget',
      pausedUntil: expectedMidnight,
    });

    // At UTC midnight rollover -> resets used_today_credits, updates used_today_date, clears daily_budget pause
    expect(await checkProviderBudgetAndCircuit(db, account.id, expectedMidnight)).toMatchObject({
      allowed: true,
      halfOpen: false,
    });
    current = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, account.id))
      .get();
    expect(current?.usedTodayCredits).toBe(0);
    expect(current?.usedTodayDate).toBe('2026-12-08');
    expect(current?.pauseReason).toBeNull();
    expect(current?.pausedUntil).toBeNull();

    // Direct checkProviderBudgetAndCircuit trips daily_budget when usedTodayCredits >= dailyBudgetCredits
    const { account: preExhausted } = await seedProviderAccount({
      dailyBudgetCredits: 5,
      usedTodayCredits: 5,
      usedTodayDate: formatUtcDate(day1),
      pauseReason: null,
      pausedUntil: null,
    });
    expect(await checkProviderBudgetAndCircuit(db, preExhausted.id, day1)).toMatchObject({
      allowed: false,
      reason: 'daily_budget',
      pausedUntil: expectedMidnight,
    });

    // Direct recordProviderSuccess on next UTC day rolls over used_today_credits and clears prior daily_budget
    const nextDayRun = expectedMidnight + 60_000;
    const rolled = await recordProviderSuccess(db, preExhausted.id, nextDayRun, 2);
    expect(rolled).toMatchObject({
      found: true,
      usedTodayCredits: 2,
      usedTodayDate: '2026-12-08',
      pauseReason: null,
      pausedUntil: null,
    });
  });

  it('persists quota_exhausted with paused_until = null across UTC rollover and rejects disabled/missing accounts', async () => {
    const day1 = Date.UTC(2026, 11, 7, 12, 0, 0);
    const day2 = Date.UTC(2026, 11, 8, 12, 0, 0);
    const { db, account } = await seedProviderAccount({
      dailyBudgetCredits: 100,
      usedTodayCredits: 25,
      usedTodayDate: formatUtcDate(day1),
    });

    await recordProviderError(db, account.id, 'PROVIDER_QUOTA_EXHAUSTED', day1);

    // Even if 5 subsequent outage errors arrive, quota_exhausted must NOT be downgraded to 15m circuit_open
    for (let i = 0; i < 5; i += 1) {
      await recordProviderError(db, account.id, 'PROVIDER_OUTAGE', day1 + (i + 1) * 1000);
    }

    let current = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, account.id))
      .get();
    expect(current?.pauseReason).toBe('quota_exhausted');
    expect(current?.pausedUntil).toBeNull();

    // Still blocked next UTC day (requires manual resume or positive quota refresh)
    expect(await checkProviderBudgetAndCircuit(db, account.id, day2)).toMatchObject({
      allowed: false,
      reason: 'quota_exhausted',
      pausedUntil: null,
    });
    current = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, account.id))
      .get();
    expect(current?.pauseReason).toBe('quota_exhausted');
    expect(current?.pausedUntil).toBeNull();
    expect(current?.usedTodayCredits).toBe(0);
    expect(current?.usedTodayDate).toBe('2026-12-08');

    // Disabled and missing account checks
    const { account: disabled } = await seedProviderAccount({ enabled: 0 });
    expect(await checkProviderBudgetAndCircuit(db, disabled.id, day1)).toMatchObject({
      allowed: false,
      reason: 'disabled',
    });
    expect(await checkProviderBudgetAndCircuit(db, 'nonexistent_prov', day1)).toMatchObject({
      allowed: false,
      reason: 'not_found',
    });
  });

  it('wraps decryptSecret failures (wrong masterKey, corrupted ciphertext, mismatched AAD) in ProviderError(PROVIDER_OUTAGE)', async () => {
    const accountId = `prov_bad_dec_${crypto.randomUUID()}`;
    const encrypted = await encryptSecret(
      env.APP_MASTER_KEY,
      JSON.stringify({ token: 'gp_secret_for_decrypt_test' }),
      providerAccountCredentialsAad(accountId),
    );
    const { account } = await seedProviderAccount({
      id: accountId,
      credentialsEncrypted: encrypted,
    });

    const wrongKey = btoa('fedcba9876543210fedcba9876543210');

    for (const [label, targetAccount, key] of [
      ['wrong masterKey', account, wrongKey],
      ['corrupted ciphertext', { ...account, credentialsEncrypted: 'v1:not-valid:ciphertext' }, env.APP_MASTER_KEY],
      ['mismatched AAD account id', { ...account, id: 'prov_other_id' }, env.APP_MASTER_KEY],
    ] as const) {
      let caught: unknown;
      try {
        await getProviderAdapter(targetAccount, { masterKey: key });
      } catch (err) {
        caught = err;
      }
      expect(isProviderError(caught), `expected ProviderError for ${label}`).toBe(true);
      expect(caught).toMatchObject({
        code: 'PROVIDER_OUTAGE',
        providerType: 'globalping',
      });
    }
  });

  it('prevents concurrent read-modify-write races in checkProviderBudgetAndCircuit from clobbering quota_exhausted or dropping credits', async () => {
    function createDbWithBeforeFirstUpdateHook(onBeforeFirstUpdate: () => Promise<void>) {
      let fired = false;
      const wrappedD1 = {
        prepare(query: string) {
          const stmt = env.DB.prepare(query);
          if (!/^\s*update\b/i.test(query)) {
            return stmt;
          }
          const runHookOnce = async () => {
            if (!fired) {
              fired = true;
              await onBeforeFirstUpdate();
            }
          };
          const wrapStmt = (target: D1PreparedStatement): D1PreparedStatement =>
            ({
              bind(...values: unknown[]) {
                return wrapStmt(target.bind(...values));
              },
              async first(colName?: string) {
                await runHookOnce();
                return colName !== undefined ? target.first(colName) : target.first();
              },
              async run() {
                await runHookOnce();
                return target.run();
              },
              async all() {
                await runHookOnce();
                return target.all();
              },
              async raw(options?: { columnNames?: boolean }) {
                await runHookOnce();
                return options !== undefined ? target.raw(options as { columnNames: true }) : target.raw();
              },
            }) as unknown as D1PreparedStatement;
          return wrapStmt(stmt);
        },
        batch: env.DB.batch.bind(env.DB),
        exec: env.DB.exec.bind(env.DB),
        withSession: env.DB.withSession?.bind(env.DB),
      } as unknown as D1Database;
      return createDb(wrappedD1);
    }

    const day1 = Date.UTC(2026, 11, 7, 15, 0, 0);
    const day2 = Date.UTC(2026, 11, 8, 0, 0, 5);
    const midnightDay2 = nextUtcMidnightMs(day1);

    // Race 1: Worker A plans to trip daily_budget, while Worker B sets quota_exhausted before Worker A's UPDATE
    const { db: realDb, account: acc1 } = await seedProviderAccount({
      dailyBudgetCredits: 10,
      usedTodayCredits: 10,
      usedTodayDate: formatUtcDate(day1),
      pauseReason: null,
      pausedUntil: null,
    });
    const raceDb1 = createDbWithBeforeFirstUpdateHook(async () => {
      await recordProviderError(realDb, acc1.id, 'PROVIDER_QUOTA_EXHAUSTED', day1 + 100);
    });
    const res1 = await checkProviderBudgetAndCircuit(raceDb1, acc1.id, day1 + 200);
    expect(res1).toMatchObject({
      allowed: false,
      reason: 'quota_exhausted',
      pausedUntil: null,
    });
    const after1 = await realDb
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, acc1.id))
      .get();
    expect(after1?.pauseReason).toBe('quota_exhausted');
    expect(after1?.pausedUntil).toBeNull();

    // Race 2: Worker A plans midnight rollover, while Worker B already rolled over and recorded 3 credits
    const { account: acc2 } = await seedProviderAccount({
      dailyBudgetCredits: 10,
      usedTodayCredits: 10,
      usedTodayDate: formatUtcDate(day1),
      pauseReason: 'daily_budget',
      pausedUntil: midnightDay2,
    });
    const raceDb2 = createDbWithBeforeFirstUpdateHook(async () => {
      await recordProviderSuccess(realDb, acc2.id, day2 - 1000, 3);
    });
    const res2 = await checkProviderBudgetAndCircuit(raceDb2, acc2.id, day2);
    expect(res2).toMatchObject({ allowed: true, halfOpen: false });
    const after2 = await realDb
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, acc2.id))
      .get();
    expect(after2?.usedTodayCredits).toBe(3);
    expect(after2?.usedTodayDate).toBe('2026-12-08');
    expect(after2?.pauseReason).toBeNull();

    // Race 3: Worker A plans to trip daily_budget after reading 10 credits, while Worker B increments to 12
    const { account: acc3 } = await seedProviderAccount({
      dailyBudgetCredits: 10,
      usedTodayCredits: 10,
      usedTodayDate: formatUtcDate(day1),
      pauseReason: null,
      pausedUntil: null,
    });
    const raceDb3 = createDbWithBeforeFirstUpdateHook(async () => {
      await realDb
        .update(providerAccounts)
        .set({ usedTodayCredits: 12 })
        .where(eq(providerAccounts.id, acc3.id));
    });
    const res3 = await checkProviderBudgetAndCircuit(raceDb3, acc3.id, day1 + 500);
    expect(res3).toMatchObject({
      allowed: false,
      reason: 'daily_budget',
      pausedUntil: midnightDay2,
    });
    const after3 = await realDb
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, acc3.id))
      .get();
    expect(after3?.usedTodayCredits).toBe(12);
    expect(after3?.pauseReason).toBe('daily_budget');
  });

  it('ignores backwards UTC date rollover on clock skew in checkProviderBudgetAndCircuit and recordProviderSuccess', async () => {
    const day2Start = Date.UTC(2026, 11, 8, 0, 0, 5);
    const skewedDay1 = Date.UTC(2026, 11, 7, 23, 59, 59);
    const day3Midnight = Date.UTC(2026, 11, 9, 0, 0, 0);

    const { db, account } = await seedProviderAccount({
      dailyBudgetCredits: 10,
      usedTodayCredits: 4,
      usedTodayDate: '2026-12-08',
      pauseReason: null,
      pausedUntil: null,
    });

    // Skewed checkProviderBudgetAndCircuit must NOT wipe credits or rewind used_today_date
    const guardRes = await checkProviderBudgetAndCircuit(db, account.id, skewedDay1);
    expect(guardRes).toMatchObject({ allowed: true, halfOpen: false });
    let current = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, account.id))
      .get();
    expect(current?.usedTodayDate).toBe('2026-12-08');
    expect(current?.usedTodayCredits).toBe(4);

    // Skewed recordProviderSuccess keeps used_today_date = '2026-12-08' and preserves prior credits
    const skewedSuccess = await recordProviderSuccess(db, account.id, skewedDay1, 2);
    expect(skewedSuccess).toMatchObject({
      found: true,
      usedTodayDate: '2026-12-08',
      usedTodayCredits: 6,
      pauseReason: null,
    });

    // Subsequent day2 call accumulates cleanly instead of rolling over a second time
    const day2Success = await recordProviderSuccess(db, account.id, day2Start, 1);
    expect(day2Success).toMatchObject({
      found: true,
      usedTodayDate: '2026-12-08',
      usedTodayCredits: 7,
      pauseReason: null,
    });

    // Skewed recordProviderSuccess hitting daily_budget pauses until midnight after 2026-12-08 (2026-12-09T00:00:00Z)
    const skewedExhaust = await recordProviderSuccess(db, account.id, skewedDay1, 3);
    expect(skewedExhaust).toMatchObject({
      found: true,
      usedTodayDate: '2026-12-08',
      usedTodayCredits: 10,
      pauseReason: 'daily_budget',
      pausedUntil: day3Midnight,
    });
  });
});
