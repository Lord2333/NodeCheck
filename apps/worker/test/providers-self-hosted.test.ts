import { env } from 'cloudflare:workers';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createDb } from '../src/db/client';
import { providerAccounts, selfHostedAgents } from '../src/db/schema';
import {
  getProviderAdapter,
  selfHostedAgentSecretAad,
} from '../src/providers/registry';
import {
  MAX_SELF_HOSTED_CONCURRENCY,
  MAX_TARGETS_PER_AGENT,
  SelfHostedFleetAdapter,
} from '../src/providers/self-hosted';
import type { SubmitCheckRequest } from '../src/providers/types';
import { encryptSecret } from '../src/security/crypto';
import { applyInitialMigration } from './helpers/migrate';

const textEncoder = new TextEncoder();

async function computeExpectedHmacHex(
  secret: string,
  timestamp: string,
  nonce: string,
  body: string,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    textEncoder.encode(`${timestamp}.${nonce}.${body}`),
  );
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

describe('SelfHostedFleetAdapter', () => {
  it('returns mode=sync with 1 batched POST per selected agent and preserves custom SNI TLS result', async () => {
    let calls = 0;
    const adapter = new SelfHostedFleetAdapter({
      agents: [{ id: 'a1', baseUrl: 'https://cn-ct.example.com', secret: 's1', probeGroup: 'cn_ct' }],
      fetchImpl: async () => {
        calls++;
        return new Response(
          JSON.stringify({
            observations: [
              {
                probeCode: 'a1',
                probeGroup: 'cn_ct',
                success: true,
                rttAvgMs: 18,
                tlsCertSubject: 'CN=www.microsoft.com',
              },
            ],
          }),
        );
      },
    });
    const res = await adapter.submitCheck(
      { signal: AbortSignal.timeout(5000) },
      {
        idempotencyKey: 'sh_1',
        checkType: 'tls_sni',
        targetHost: '203.0.113.10',
        targetPort: 443,
        targetSni: 'www.microsoft.com',
        probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );
    expect(calls).toBe(1);
    expect(res.mode).toBe('sync');
    expect(res.immediateObservations?.[0]?.tlsCertSubject).toBe('CN=www.microsoft.com');
    expect(res.immediateObservations?.[0]?.rttAvgMs).toBe(18);
    expect(res.immediateObservations?.[0]?.errorClass).toBe('none');
  });

  it('signs POST /v1/probe with exact X-NC-Timestamp, X-NC-Nonce, X-NC-Signature HMAC-SHA256 and clamps timeout <= 5000ms', async () => {
    const fixedNowMs = 1_765_120_000_000;
    const secret = 'my_super_hmac_signing_key_9911';
    let capturedUrl = '';
    let capturedHeaders: Headers | null = null;
    let capturedBody = '';

    const adapter = new SelfHostedFleetAdapter({
      agents: [
        {
          id: 'agent_sh_ct',
          name: 'Shanghai Telecom',
          baseUrl: 'https://probe-sh.example.com/',
          secret,
          probeGroup: 'cn_ct',
          supportsIpv6: true,
        },
      ],
      nowMs: () => fixedNowMs,
      fetchImpl: async (input, init) => {
        capturedUrl = String(input);
        capturedHeaders = new Headers(init?.headers);
        capturedBody = typeof init?.body === 'string' ? init.body : '';
        return new Response(
          JSON.stringify({
            ok: true,
            observations: [
              {
                idempotencyKey: 'idem_hmac_1',
                probeCode: 'agent_sh_ct',
                probeGroup: 'cn_ct',
                resolvedIp: '203.0.113.10',
                ipVersion: 4,
                connectedIpKnown: true,
                success: true,
                rttAvgMs: 22.5,
                errorClass: 'none',
              },
            ],
          }),
          { status: 200 },
        );
      },
    });

    const res = await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'idem_hmac_1',
        checkType: 'tcping',
        targetHost: '203.0.113.10',
        targetPort: 443,
        probeSelection: { probeCodes: ['agent_sh_ct'] },
        timeoutMs: 25_000,
      },
    );

    expect(capturedUrl).toBe('https://probe-sh.example.com/v1/probe');
    expect(capturedHeaders).not.toBeNull();
    const ts = capturedHeaders!.get('X-NC-Timestamp') ?? '';
    const nonce = capturedHeaders!.get('X-NC-Nonce') ?? '';
    const sig = capturedHeaders!.get('X-NC-Signature') ?? '';
    expect(ts).toBe(String(Math.floor(fixedNowMs / 1000)));
    expect(nonce.length).toBeGreaterThanOrEqual(16);

    const expectedSig = await computeExpectedHmacHex(secret, ts, nonce, capturedBody);
    expect(sig).toBe(expectedSig);

    const parsedBody = JSON.parse(capturedBody) as {
      targets: Array<{ timeoutMs: number; targetHost: string; targetPort: number; checkType: string }>;
    };
    expect(parsedBody.targets).toHaveLength(1);
    expect(parsedBody.targets[0]?.timeoutMs).toBe(5000);
    expect(res.immediateObservations?.[0]).toMatchObject({
      probeCode: 'agent_sh_ct',
      probeGroup: 'cn_ct',
      resolvedIp: '203.0.113.10',
      ipVersion: 4,
      connectedIpKnown: true,
      success: true,
      rttAvgMs: 22.5,
      errorClass: 'none',
    });
  });

  it('chunks submitBatch of 12 targets into exactly 2 POSTs (10 + 2) per agent and maps observations back to each request', async () => {
    expect(MAX_TARGETS_PER_AGENT).toBe(10);
    const batchSizesByAgent = new Map<string, number[]>();

    const adapter = new SelfHostedFleetAdapter({
      agents: [
        { id: 'a1', baseUrl: 'https://a1.example.com', secret: 'secret_a1', probeGroup: 'cn_ct' },
        { id: 'a2', baseUrl: 'https://a2.example.com', secret: 'secret_a2', probeGroup: 'overseas' },
      ],
      fetchImpl: async (input, init) => {
        const url = String(input);
        const agentId = url.includes('a1.example.com') ? 'a1' : 'a2';
        const probeGroup = agentId === 'a1' ? 'cn_ct' : 'overseas';
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          targets: Array<{ id: string; idempotencyKey: string; targetHost: string }>;
        };
        const sizes = batchSizesByAgent.get(agentId) ?? [];
        sizes.push(body.targets.length);
        batchSizesByAgent.set(agentId, sizes);

        return new Response(
          JSON.stringify({
            ok: true,
            observations: body.targets.map((t) => ({
              targetId: t.id,
              idempotencyKey: t.idempotencyKey,
              probeCode: agentId,
              probeGroup,
              resolvedIp: t.targetHost,
              ipVersion: 4,
              connectedIpKnown: true,
              success: true,
              rttAvgMs: agentId === 'a1' ? 15 : 42,
              errorClass: 'none',
            })),
          }),
          { status: 200 },
        );
      },
    });

    const requests: SubmitCheckRequest[] = Array.from({ length: 12 }, (_, idx) => ({
      idempotencyKey: `batch_req_${idx}`,
      checkType: 'tcping',
      targetHost: `203.0.113.${idx + 1}`,
      targetPort: 443,
      probeSelection: { groups: ['cn_ct', 'overseas'], limitPerGroup: 1 },
      timeoutMs: 3000,
    }));

    const results = await adapter.submitBatch({}, requests);
    expect(batchSizesByAgent.get('a1')).toEqual([10, 2]);
    expect(batchSizesByAgent.get('a2')).toEqual([10, 2]);
    expect(results).toHaveLength(12);
    for (let i = 0; i < 12; i++) {
      expect(results[i]?.mode).toBe('sync');
      expect(results[i]?.immediateObservations).toHaveLength(2);
      const ips = results[i]?.immediateObservations?.map((o) => o.resolvedIp);
      expect(ips).toEqual([`203.0.113.${i + 1}`, `203.0.113.${i + 1}`]);
    }
  });

  it('enforces maxRedirects: 0 so 302 redirects NEVER forward X-NC-Signature, and blocks SSRF/credential agent baseUrls', async () => {
    const calledUrls: string[] = [];
    const redirectAdapter = new SelfHostedFleetAdapter({
      agents: [
        {
          id: 'a_redir',
          baseUrl: 'https://redir-agent.example.com',
          secret: 'hmac_secret_do_not_forward',
          probeGroup: 'overseas',
        },
      ],
      fetchImpl: async (input) => {
        calledUrls.push(String(input));
        return new Response(null, {
          status: 302,
          headers: { Location: 'https://attacker.example.com/steal-hmac' },
        });
      },
    });

    await expect(
      redirectAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'redir_1',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
          timeoutMs: 3000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE', providerType: 'self_hosted' });

    expect(calledUrls).toEqual(['https://redir-agent.example.com/v1/probe']);

    // Private SSRF agent baseUrl & embedded-credential baseUrl must be rejected before fetchImpl runs
    let ssrfFetchCalled = false;
    for (const badBaseUrl of [
      'http://169.254.169.254',
      'http://127.0.0.1:8080',
      'https://user:pass@agent.example.com',
    ]) {
      const badAdapter = new SelfHostedFleetAdapter({
        agents: [{ id: 'bad', baseUrl: badBaseUrl, secret: 'sec_123', probeGroup: 'overseas' }],
        fetchImpl: async () => {
          ssrfFetchCalled = true;
          return new Response('{}', { status: 200 });
        },
      });
      await expect(
        badAdapter.submitCheck(
          {},
          {
            idempotencyKey: 'ssrf_1',
            checkType: 'tcping',
            targetHost: '203.0.113.10',
            targetPort: 443,
            probeSelection: { probeCodes: ['bad'] },
            timeoutMs: 3000,
          },
        ),
      ).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE', providerType: 'self_hosted' });
    }
    expect(ssrfFetchCalled).toBe(false);
  });

  it('caps concurrent outbound agent HTTP requests at <= 4 across 6 selected agents', async () => {
    expect(MAX_SELF_HOSTED_CONCURRENCY).toBe(4);
    let inFlight = 0;
    let peakInFlight = 0;

    const agents = Array.from({ length: 6 }, (_, i) => ({
      id: `a${i + 1}`,
      baseUrl: `https://agent-${i + 1}.example.com`,
      secret: `secret_${i + 1}`,
      probeGroup: 'overseas' as const,
    }));

    const adapter = new SelfHostedFleetAdapter({
      agents,
      fetchImpl: async (input) => {
        inFlight++;
        if (inFlight > peakInFlight) peakInFlight = inFlight;
        await new Promise((r) => setTimeout(r, 20));
        inFlight--;
        const match = /agent-(\d+)/.exec(String(input));
        const id = `a${match?.[1] ?? '0'}`;
        return new Response(
          JSON.stringify({
            ok: true,
            observations: [{ probeCode: id, probeGroup: 'overseas', success: true, rttAvgMs: 10, errorClass: 'none' }],
          }),
          { status: 200 },
        );
      },
    });

    const res = await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'conc_1',
        checkType: 'tcping',
        targetHost: '203.0.113.10',
        targetPort: 443,
        probeSelection: { groups: ['overseas'], limitPerGroup: 6 },
        timeoutMs: 5000,
      },
    );

    expect(peakInFlight).toBeLessThanOrEqual(4);
    expect(peakInFlight).toBeGreaterThanOrEqual(2);
    expect(res.immediateObservations).toHaveLength(6);
  });

  it('never leaks agent secrets in JSON serialization, ProviderError messages/causes, or partial-failure errorDetail', async () => {
    const literalSecret = 'ULTRA_TOP_SECRET_AGENT_KEY_998877';

    const singleAdapter = new SelfHostedFleetAdapter({
      agents: [
        { id: 'a_leak', baseUrl: 'https://leak.example.com', secret: literalSecret, probeGroup: 'cn_ct' },
      ],
      fetchImpl: async () => {
        throw new Error(`connection error echoing ${literalSecret} in message`);
      },
    });

    expect(JSON.stringify(singleAdapter)).not.toContain(literalSecret);

    let caughtErr: unknown;
    try {
      await singleAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'leak_1',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { probeCodes: ['a_leak'] },
          timeoutMs: 3000,
        },
      );
    } catch (err) {
      caughtErr = err;
    }

    expect(caughtErr).toBeDefined();
    const errObj = caughtErr as Error & { cause?: unknown };
    expect(errObj.message).not.toContain(literalSecret);
    expect(JSON.stringify(errObj.cause ?? '')).not.toContain(literalSecret);

    // Partial failure with 2 agents: healthy observation returned, failing agent yields scrubbed probe_error
    const multiAdapter = new SelfHostedFleetAdapter({
      agents: [
        { id: 'a_ok', baseUrl: 'https://ok.example.com', secret: 'other_secret_111', probeGroup: 'cn_ct' },
        { id: 'a_bad', baseUrl: 'https://bad.example.com', secret: literalSecret, probeGroup: 'cn_cu' },
      ],
      fetchImpl: async (input) => {
        if (String(input).includes('ok.example.com')) {
          return new Response(
            JSON.stringify({
              observations: [{ probeCode: 'a_ok', probeGroup: 'cn_ct', success: true, rttAvgMs: 12, errorClass: 'none' }],
            }),
            { status: 200 },
          );
        }
        return new Response(`upstream failed with secret=${literalSecret}`, { status: 500 });
      },
    });

    const partial = await multiAdapter.submitCheck(
      {},
      {
        idempotencyKey: 'partial_1',
        checkType: 'tcping',
        targetHost: '203.0.113.10',
        targetPort: 443,
        probeSelection: { groups: ['cn_ct', 'cn_cu'], limitPerGroup: 1 },
        timeoutMs: 3000,
      },
    );
    expect(partial.mode).toBe('sync');
    expect(partial.immediateObservations).toHaveLength(2);
    const badObs = partial.immediateObservations?.find((o) => o.probeCode === 'a_bad');
    expect(badObs?.success).toBe(false);
    expect(badObs?.errorClass).toBe('probe_error');
    expect(badObs?.errorDetail ?? '').not.toContain(literalSecret);
  });

  it('implements getCapabilities, listProbes, getQuota, pollResult, and PROBE_UNAVAILABLE when no agents match', async () => {
    const adapter = new SelfHostedFleetAdapter({
      agents: [
        {
          id: 'a_ct',
          name: 'Shanghai CT',
          baseUrl: 'https://ct.example.com',
          secret: 'sec_ct',
          probeGroup: 'cn_ct',
          country: 'CN',
          region: 'Shanghai',
          isp: 'China Telecom',
          supportsIpv6: true,
          online: true,
          enabled: true,
        },
        {
          id: 'a_off',
          name: 'Offline Agent',
          baseUrl: 'https://off.example.com',
          secret: 'sec_off',
          probeGroup: 'cn_cu',
          supportsIpv6: false,
          online: false,
          enabled: true,
        },
      ],
    });

    expect(adapter.type).toBe('self_hosted');
    expect(adapter.getCapabilities()).toEqual({
      supportsTcpPing: true,
      supportsIcmpPing: true,
      supportsDns: true,
      supportsCustomSniTls: true,
      supportsIpv6: true,
      returnsConnectedIp: true,
      supportsIdempotencyKey: true,
      billingModel: 'self_hosted_zero',
      resultTtlSec: null,
      recommendedMinPollSec: 0,
    });

    const probes = await adapter.listProbes({});
    expect(probes).toHaveLength(2);
    expect(probes[0]).toMatchObject({
      probeCode: 'a_ct',
      displayName: 'Shanghai CT',
      probeGroup: 'cn_ct',
      supportsIpv6: true,
      online: true,
    });
    expect(probes[1]).toMatchObject({
      probeCode: 'a_off',
      online: false,
    });

    const quota = await adapter.getQuota({ nowMs: 1_765_000_000_000 });
    expect(quota).toMatchObject({
      billingModel: 'self_hosted_zero',
      remainingCredits: null,
      totalCredits: null,
      syncedAt: 1_765_000_000_000,
    });

    const polled = await adapter.pollResult({}, 'any_task_id');
    expect(polled).toEqual({ status: 'completed', observations: [] });

    // Selecting offline-only group yields PROBE_UNAVAILABLE
    await expect(
      adapter.submitCheck(
        {},
        {
          idempotencyKey: 'no_match_1',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { groups: ['cn_cu'], limitPerGroup: 1 },
          timeoutMs: 3000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE', providerType: 'self_hosted' });
  });

  it('always stamps authoritative agent id, probeGroup, and name instead of agent-reported probeCode/probeGroup', async () => {
    const adapter = new SelfHostedFleetAdapter({
      agents: [
        {
          id: 'agent_d1_ct_001',
          name: 'Shanghai Telecom',
          baseUrl: 'https://ct-auth.example.com',
          secret: 'sec_ct_auth',
          probeGroup: 'cn_ct',
        },
        {
          id: 'agent_d1_os_002',
          name: 'Tokyo Overseas',
          baseUrl: 'https://os-auth.example.com',
          secret: 'sec_os_auth',
          probeGroup: 'overseas',
        },
      ],
      fetchImpl: async (input) => {
        if (String(input).includes('ct-auth.example.com')) {
          return new Response(
            JSON.stringify({
              ok: true,
              observations: [
                {
                  probeCode: 'container-xyz',
                  probeGroup: 'other',
                  probeLabel: 'docker-hostname',
                  resolvedIp: '203.0.113.10',
                  ipVersion: 4,
                  connectedIpKnown: true,
                  success: true,
                  rttAvgMs: 18,
                  errorClass: 'none',
                },
              ],
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            ok: true,
            observations: [
              {
                probeCode: 'agent_d1_ct_001',
                probeGroup: 'cn_ct',
                probeLabel: 'Spoofed CT Agent',
                resolvedIp: '203.0.113.10',
                ipVersion: 4,
                connectedIpKnown: true,
                success: true,
                rttAvgMs: 42,
                errorClass: 'none',
              },
            ],
          }),
          { status: 200 },
        );
      },
    });

    const res = await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'auth_meta_1',
        checkType: 'tcping',
        targetHost: '203.0.113.10',
        targetPort: 443,
        probeSelection: { groups: ['cn_ct', 'overseas'], limitPerGroup: 1 },
        timeoutMs: 3000,
      },
    );

    expect(res.mode).toBe('sync');
    expect(res.immediateObservations).toHaveLength(2);
    const ctObs = res.immediateObservations?.find((o) => o.probeCode === 'agent_d1_ct_001');
    const osObs = res.immediateObservations?.find((o) => o.probeCode === 'agent_d1_os_002');
    expect(ctObs).toMatchObject({
      probeCode: 'agent_d1_ct_001',
      probeGroup: 'cn_ct',
      probeLabel: 'Shanghai Telecom',
      rttAvgMs: 18,
    });
    expect(osObs).toMatchObject({
      probeCode: 'agent_d1_os_002',
      probeGroup: 'overseas',
      probeLabel: 'Tokyo Overseas',
      rttAvgMs: 42,
    });
  });

  it('signs X-NC-Timestamp with fresh nowMsFn() even when ctx.nowMs is stale (> 120s behind)', async () => {
    const staleCtxNowMs = 1_765_120_000_000;
    let currentClockMs = staleCtxNowMs + 180_000; // 180s ahead of ctx.nowMs
    const secret = 'fresh_ts_signing_secret';
    const captured: Array<{ ts: string; nonce: string; sig: string; body: string }> = [];

    const adapter = new SelfHostedFleetAdapter({
      agents: [
        {
          id: 'agent_ts_1',
          name: 'Fresh TS Agent',
          baseUrl: 'https://fresh-ts.example.com',
          secret,
          probeGroup: 'cn_ct',
        },
      ],
      nowMs: () => currentClockMs,
      fetchImpl: async (_input, init) => {
        const headers = new Headers(init?.headers);
        const body = typeof init?.body === 'string' ? init.body : '';
        captured.push({
          ts: headers.get('X-NC-Timestamp') ?? '',
          nonce: headers.get('X-NC-Nonce') ?? '',
          sig: headers.get('X-NC-Signature') ?? '',
          body,
        });
        return new Response(
          JSON.stringify({
            ok: true,
            observations: [
              {
                probeCode: 'agent_ts_1',
                probeGroup: 'cn_ct',
                success: true,
                rttAvgMs: 15,
                errorClass: 'none',
              },
            ],
          }),
          { status: 200 },
        );
      },
    });

    const res1 = await adapter.submitCheck(
      { nowMs: staleCtxNowMs },
      {
        idempotencyKey: 'fresh_ts_1',
        checkType: 'tcping',
        targetHost: '203.0.113.10',
        targetPort: 443,
        probeSelection: { probeCodes: ['agent_ts_1'] },
        timeoutMs: 3000,
      },
    );

    const expectedTs1 = String(Math.floor(currentClockMs / 1000));
    expect(captured).toHaveLength(1);
    expect(captured[0]!.ts).toBe(expectedTs1);
    expect(captured[0]!.ts).not.toBe(String(Math.floor(staleCtxNowMs / 1000)));
    expect(captured[0]!.sig).toBe(
      await computeExpectedHmacHex(secret, expectedTs1, captured[0]!.nonce, captured[0]!.body),
    );
    // ctx.nowMs is still preserved for observedAt fallback timestamps
    expect(res1.immediateObservations?.[0]?.observedAt).toBe(staleCtxNowMs);

    // Simulate slow chunk progression (+75s later) still passing the same hoisted stale ctx.nowMs
    currentClockMs += 75_000;
    await adapter.submitCheck(
      { nowMs: staleCtxNowMs },
      {
        idempotencyKey: 'fresh_ts_2',
        checkType: 'tcping',
        targetHost: '203.0.113.11',
        targetPort: 443,
        probeSelection: { probeCodes: ['agent_ts_1'] },
        timeoutMs: 3000,
      },
    );

    const expectedTs2 = String(Math.floor(currentClockMs / 1000));
    expect(captured).toHaveLength(2);
    expect(captured[1]!.ts).toBe(expectedTs2);
    expect(captured[1]!.sig).toBe(
      await computeExpectedHmacHex(secret, expectedTs2, captured[1]!.nonce, captured[1]!.body),
    );
  });
});

describe('getProviderAdapter D1 integration for self_hosted', () => {
  beforeAll(async () => {
    await applyInitialMigration(env.DB);
  });

  beforeEach(async () => {
    const db = createDb(env.DB);
    await db.delete(selfHostedAgents);
    await db.delete(providerAccounts);
  });

  it('loads enabled/online self_hosted_agents from D1, decrypts secrets with record AAD, and ignores offline/disabled agents', async () => {
    const db = createDb(env.DB);
    const now = Date.now();
    const accountId = `prov_sh_${crypto.randomUUID()}`;
    const onlineAgentId = `agent_on_${crypto.randomUUID()}`;
    const offlineAgentId = `agent_off_${crypto.randomUUID()}`;
    const disabledAgentId = `agent_dis_${crypto.randomUUID()}`;

    const onlineSecret = 'd1_decrypted_agent_secret_xyz';
    const onlineEnc = await encryptSecret(
      env.APP_MASTER_KEY,
      onlineSecret,
      selfHostedAgentSecretAad(onlineAgentId),
    );
    const offlineEnc = await encryptSecret(
      env.APP_MASTER_KEY,
      'offline_secret',
      selfHostedAgentSecretAad(offlineAgentId),
    );
    const disabledEnc = await encryptSecret(
      env.APP_MASTER_KEY,
      'disabled_secret',
      selfHostedAgentSecretAad(disabledAgentId),
    );

    const account = await db
      .insert(providerAccounts)
      .values({
        id: accountId,
        providerType: 'self_hosted',
        name: 'My Self-Hosted Fleet',
        enabled: 1,
        priority: 10,
        credentialsEncrypted: null,
        configJson: '{}',
        capabilitiesJson: '{}',
        createdAt: now,
        updatedAt: now,
      })
      .returning()
      .get();

    await db.insert(selfHostedAgents).values([
      {
        id: onlineAgentId,
        providerAccountId: accountId,
        name: 'CT Online',
        baseUrl: 'https://ct-online.example.com',
        secretEncrypted: onlineEnc,
        country: 'CN',
        region: 'Guangdong',
        isp: 'China Telecom',
        probeGroup: 'cn_ct',
        supportsIpv6: 1,
        supportsIcmp: 1,
        supportsCustomSniTls: 1,
        enabled: 1,
        online: 1,
        createdAt: now,
        updatedAt: now,
      },
      {
        id: offlineAgentId,
        providerAccountId: accountId,
        name: 'CU Offline',
        baseUrl: 'https://cu-offline.example.com',
        secretEncrypted: offlineEnc,
        probeGroup: 'cn_cu',
        supportsIpv6: 0,
        supportsIcmp: 1,
        supportsCustomSniTls: 1,
        enabled: 1,
        online: 0,
        createdAt: now + 1,
        updatedAt: now + 1,
      },
      {
        id: disabledAgentId,
        providerAccountId: accountId,
        name: 'CM Disabled',
        baseUrl: 'https://cm-disabled.example.com',
        secretEncrypted: disabledEnc,
        probeGroup: 'cn_cm',
        supportsIpv6: 0,
        supportsIcmp: 1,
        supportsCustomSniTls: 1,
        enabled: 0,
        online: 1,
        createdAt: now + 2,
        updatedAt: now + 2,
      },
    ]);

    const seenUrls: string[] = [];
    let verifiedHmacMatch = false;

    const adapter = await getProviderAdapter(account!, {
      db,
      masterKey: env.APP_MASTER_KEY,
      fetchImpl: async (input, init) => {
        seenUrls.push(String(input));
        const h = new Headers(init?.headers);
        const body = String(init?.body ?? '');
        const expected = await computeExpectedHmacHex(
          onlineSecret,
          h.get('X-NC-Timestamp') ?? '',
          h.get('X-NC-Nonce') ?? '',
          body,
        );
        verifiedHmacMatch = h.get('X-NC-Signature') === expected;
        return new Response(
          JSON.stringify({
            ok: true,
            observations: [
              {
                probeCode: onlineAgentId,
                probeGroup: 'cn_ct',
                success: true,
                rttAvgMs: 14,
                tlsCertSubject: 'CN=www.microsoft.com',
                errorClass: 'none',
              },
            ],
          }),
          { status: 200 },
        );
      },
    });

    expect(adapter.type).toBe('self_hosted');
    const probes = await adapter.listProbes({});
    // Disabled agent excluded; online + offline enabled agents included with accurate online flag
    expect(probes.map((p) => ({ code: p.probeCode, online: p.online }))).toEqual([
      { code: onlineAgentId, online: true },
      { code: offlineAgentId, online: false },
    ]);

    const result = await adapter.submitCheck(
      {},
      {
        idempotencyKey: 'd1_check_1',
        checkType: 'tls_sni',
        targetHost: '203.0.113.10',
        targetPort: 443,
        targetSni: 'www.microsoft.com',
        probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm'], limitPerGroup: 1 },
        timeoutMs: 5000,
      },
    );

    expect(seenUrls).toEqual(['https://ct-online.example.com/v1/probe']);
    expect(verifiedHmacMatch).toBe(true);
    expect(result.mode).toBe('sync');
    expect(result.immediateObservations?.[0]?.tlsCertSubject).toBe('CN=www.microsoft.com');

    // Missing db -> PROVIDER_OUTAGE
    await expect(
      getProviderAdapter(account!, { masterKey: env.APP_MASTER_KEY }),
    ).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE', providerType: 'self_hosted' });

    // Missing masterKey when online agent has encrypted secret -> PROVIDER_OUTAGE
    await expect(
      getProviderAdapter(account!, { db }),
    ).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE', providerType: 'self_hosted' });

    // Wrong AAD on encrypted agent secret -> PROVIDER_OUTAGE
    const badAadAgentId = `agent_bad_aad_${crypto.randomUUID()}`;
    const wrongAadCipher = await encryptSecret(
      env.APP_MASTER_KEY,
      'mismatched_aad_secret',
      selfHostedAgentSecretAad('agent_some_other_id'),
    );
    await db.insert(selfHostedAgents).values({
      id: badAadAgentId,
      providerAccountId: accountId,
      name: 'Bad AAD Agent',
      baseUrl: 'https://bad-aad.example.com',
      secretEncrypted: wrongAadCipher,
      probeGroup: 'overseas',
      supportsIpv6: 0,
      supportsIcmp: 1,
      supportsCustomSniTls: 1,
      enabled: 1,
      online: 1,
      createdAt: now + 3,
      updatedAt: now + 3,
    });
    await expect(
      getProviderAdapter(account!, { db, masterKey: env.APP_MASTER_KEY }),
    ).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE', providerType: 'self_hosted' });
  });

  it('matches cross-language Go probe-agent golden HMAC-SHA256 signature vector byte-for-byte', async () => {
    const { signSelfHostedRequest } = await import('../src/providers/self-hosted');
    const signed = await signSelfHostedRequest('golden-shared-secret', '{"targets":[]}', {
      nowMs: 1_765_120_000_000,
      nonce: 'golden-nonce-001',
    });
    expect(signed.timestamp).toBe('1765120000');
    expect(signed.nonce).toBe('golden-nonce-001');
    expect(signed.signature).toBe(
      'abc2c2205b66c81afa185ecef82a843c65a0ae110653b0f61655b0f4af3b5517',
    );
  });

  it('hardens ipVersion filtering, NaN maxConcurrency, query/hash baseUrl rejection, strict targetId matching, and errorClass coercion (I9a)', async () => {
    // 1. Rejects agent baseUrl with query or hash fragment via PROVIDER_OUTAGE
    const badQueryAdapter = new SelfHostedFleetAdapter({
      agents: [
        {
          id: 'agent_q',
          name: 'Query Agent',
          baseUrl: 'https://agent.example.com/probe?token=abc',
          secret: 'sec_q',
          probeGroup: 'cn_ct',
        },
      ],
      fetchImpl: async () => new Response('{}', { status: 200 }),
    });
    await expect(
      badQueryAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'i9a_q',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { probeCodes: ['agent_q'] },
          timeoutMs: 3000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE', providerType: 'self_hosted' });

    const badHashAdapter = new SelfHostedFleetAdapter({
      agents: [
        {
          id: 'agent_h',
          name: 'Hash Agent',
          baseUrl: 'https://agent.example.com/probe#frag',
          secret: 'sec_h',
          probeGroup: 'cn_ct',
        },
      ],
      fetchImpl: async () => new Response('{}', { status: 200 }),
    });
    await expect(
      badHashAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'i9a_h',
          checkType: 'tcping',
          targetHost: '203.0.113.10',
          targetPort: 443,
          probeSelection: { probeCodes: ['agent_h'] },
          timeoutMs: 3000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROVIDER_OUTAGE', providerType: 'self_hosted' });

    // 2. Honors probeSelection.ipVersion=6, handles NaN maxConcurrency, rejects positional fallback on unknown targetId,
    //    and coerces success=false + errorClass='none' to 'target_unreachable'
    const capturedPayloads: Array<Record<string, unknown>> = [];
    const fleetAdapter = new SelfHostedFleetAdapter({
      maxConcurrency: Number.NaN,
      agents: [
        {
          id: 'agent_v4_only',
          name: 'V4 Only',
          baseUrl: 'https://v4.example.com',
          secret: 'sec_v4',
          probeGroup: 'cn_ct',
          supportsIpv6: false,
        },
        {
          id: 'agent_v6',
          name: 'V6 Ready',
          baseUrl: 'https://v6.example.com',
          secret: 'sec_v6',
          probeGroup: 'cn_ct',
          supportsIpv6: true,
        },
      ],
      fetchImpl: async (input, init) => {
        expect(String(input)).toContain('v6.example.com');
        const reqBody = JSON.parse(String(init?.body ?? '{}')) as {
          targets?: Array<{ id?: string; ipVersion?: number }>;
        };
        capturedPayloads.push(reqBody as Record<string, unknown>);
        const firstTargetId = reqBody.targets?.[0]?.id ?? 'missing_first_id';
        return new Response(
          JSON.stringify({
            ok: true,
            observations: [
              // Valid target t_fail with buggy errorClass: 'none' -> must coerce to 'target_unreachable'
              {
                targetId: firstTargetId,
                success: false,
                errorClass: 'none',
                errorMessage: 'dial failed',
              },
              // Unrecognized targetId -> MUST NOT fall back positionally onto t_missing!
              {
                targetId: 't_bogus_unknown_id',
                success: true,
                rttAvgMs: 12,
                errorClass: 'none',
              },
            ],
          }),
          { status: 200 },
        );
      },
    });

    const batchRes = await fleetAdapter.submitBatch({}, [
      {
        idempotencyKey: 't_fail',
        checkType: 'tcping',
        targetHost: '2001:db8::1',
        targetPort: 443,
        probeSelection: { groups: ['cn_ct'], ipVersion: 6 },
        timeoutMs: 3000,
      },
      {
        idempotencyKey: 't_missing',
        checkType: 'tcping',
        targetHost: '2001:db8::2',
        targetPort: 443,
        probeSelection: { groups: ['cn_ct'], ipVersion: 6 },
        timeoutMs: 3000,
      },
    ]);

    expect(capturedPayloads).toHaveLength(1);
    const targetsSent = capturedPayloads[0]?.targets as Array<Record<string, unknown>>;
    expect(targetsSent).toHaveLength(2);
    expect(targetsSent[0]?.ipVersion).toBe(6);
    expect(targetsSent[1]?.ipVersion).toBe(6);

    const failObs = batchRes[0]?.immediateObservations ?? [];
    expect(failObs).toHaveLength(1);
    expect(failObs[0]).toMatchObject({
      probeCode: 'agent_v6',
      success: false,
      errorClass: 'target_unreachable',
    });

    const missingObs = batchRes[1]?.immediateObservations ?? [];
    expect(missingObs).toHaveLength(1);
    expect(missingObs[0]).toMatchObject({
      probeCode: 'agent_v6',
      success: false,
      errorClass: 'probe_error',
    });
  });
});
