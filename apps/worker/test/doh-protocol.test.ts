import { describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_DNS_CACHE_TTL_SEC,
  DEFAULT_DOH_ENDPOINTS,
  DEFAULT_DOH_TIMEOUT_MS,
  MAX_DNS_CACHE_TTL_SEC,
  MIN_DNS_CACHE_TTL_SEC,
  SubrequestBudget,
  queryDohRecords,
  resolveEffectiveIpVersions,
  resolveNodeIpProtocolFromDoh,
} from '../src/dns/doh';
import { isPrivateOrReservedIp } from '../src/security/ssrf';

describe('SubrequestBudget', () => {
  it('enforces shared subrequest limit atomically without over-consuming', () => {
    const budget = new SubrequestBudget(32);
    expect(budget.limit).toBe(32);
    expect(budget.used).toBe(0);
    expect(budget.remaining()).toBe(32);

    expect(budget.consume(0)).toBe(true);
    expect(budget.used).toBe(0);

    expect(budget.consume(20)).toBe(true);
    expect(budget.used).toBe(20);
    expect(budget.remaining()).toBe(12);

    expect(budget.consume(13)).toBe(false);
    expect(budget.used).toBe(20);
    expect(budget.remaining()).toBe(12);

    expect(budget.consume(12)).toBe(true);
    expect(budget.used).toBe(32);
    expect(budget.remaining()).toBe(0);

    expect(budget.consume(1)).toBe(false);
    expect(budget.used).toBe(32);
    expect(budget.remaining()).toBe(0);
  });

  it('rejects invalid limits or consume counts', () => {
    expect(() => new SubrequestBudget(-1)).toThrow(RangeError);
    expect(() => new SubrequestBudget(Number.NaN)).toThrow(RangeError);
    expect(() => new SubrequestBudget(1.5)).toThrow(RangeError);

    const budget = new SubrequestBudget(4);
    expect(() => budget.consume(-2)).toThrow(RangeError);
    expect(() => budget.consume(1.5)).toThrow(RangeError);
    expect(() => budget.consume(Number.POSITIVE_INFINITY)).toThrow(RangeError);
  });
});

describe('4-layer DoH IP protocol detection', () => {
  it('exports the exact Spec V0.2.1 DoH defaults and TTL bounds', () => {
    expect(DEFAULT_DOH_ENDPOINTS).toEqual([
      'https://cloudflare-dns.com/dns-query',
      'https://dns.alidns.com/resolve',
    ]);
    expect(DEFAULT_DNS_CACHE_TTL_SEC).toBe(21600);
    expect(MIN_DNS_CACHE_TTL_SEC).toBe(300);
    expect(MAX_DNS_CACHE_TTL_SEC).toBe(86400);
    expect(DEFAULT_DOH_TIMEOUT_MS).toBe(2000);
  });

  it('identifies opaque AAAA-only domain without any v6 name hint as ipv6 (dns_aaaa_only)', async () => {
    const budget = new SubrequestBudget(32);
    const seenHeaders: Array<string | null> = [];
    const fakeFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      seenHeaders.push(new Headers(init?.headers).get('accept'));
      if (url.includes('type=AAAA')) {
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 28, TTL: 60, data: '2001:db8::9' }] }),
        );
      }
      return new Response(JSON.stringify({ Status: 0, Answer: [] }));
    };

    const doh = await queryDohRecords('jp01.myproxy.xyz', {
      endpoints: ['https://cloudflare-dns.com/dns-query'],
      budget,
      fetchImpl: fakeFetch,
    });
    const res = resolveNodeIpProtocolFromDoh(
      { host: 'jp01.myproxy.xyz', name: '东京01', tags: [], ipVersionOverride: 'auto' },
      doh,
      1_000_000,
    );

    expect(res).toMatchObject({
      detectedIpProtocol: 'ipv6',
      ipProtocolSource: 'dns_aaaa_only',
      ipv4Addresses: [],
      ipv6Addresses: ['2001:db8::9'],
      conflictWarning: null,
    });
    expect(res.ttlExpiresAt - 1_000_000).toBe(300_000); // clamped from 60s to 300s
    expect(budget.used).toBe(2);
    expect(seenHeaders).toEqual(['application/dns-json', 'application/dns-json']);
  });

  it('locks A-only domain named 香港-v6 to ipv4 with conflictWarning, and returns [] for unknown protocol', () => {
    const res = resolveNodeIpProtocolFromDoh(
      { host: 'v6.example.com', name: '香港-v6', tags: [], ipVersionOverride: 'auto' },
      { ok: true, ipv4: ['203.0.113.10'], ipv6: [], minTtlSec: 600 },
      1_000_000,
    );
    expect(res.detectedIpProtocol).toBe('ipv4');
    expect(res.ipProtocolSource).toBe('dns_a_only');
    expect(res.ipv4Addresses).toEqual(['203.0.113.10']);
    expect(res.conflictWarning).toContain('A 记录');
    expect(res.ttlExpiresAt - 1_000_000).toBe(600_000);

    expect(
      resolveEffectiveIpVersions(
        {
          host: 'x.example.com',
          name: 'X',
          tags: [],
          ipVersionOverride: 'auto',
          detectedIpProtocol: 'unknown',
          ipProtocolSource: 'unknown',
        },
        'dual_both',
      ),
    ).toEqual([]);
  });

  it('handles omitted Answer field on NODATA responses and strips private/reserved/invalid IPs while deduplicating', async () => {
    const budget = new SubrequestBudget(32);
    const fakeFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('type=A&') || url.endsWith('type=A')) {
        return new Response(
          JSON.stringify({
            Status: 0,
            Answer: [
              { type: 5, TTL: 30, data: 'alias.example.com.' }, // CNAME ignored
              { type: 1, TTL: 60, data: '127.0.0.1' }, // loopback stripped
              { type: 1, TTL: 60, data: '10.0.0.5' }, // RFC1918 stripped
              { type: 1, TTL: 60, data: '172.16.1.2' }, // RFC1918 stripped
              { type: 1, TTL: 60, data: '192.168.0.1' }, // RFC1918 stripped
              { type: 1, TTL: 60, data: '100.64.0.1' }, // CGNAT stripped
              { type: 1, TTL: 60, data: '169.254.169.254' }, // link-local stripped
              { type: 1, TTL: 60, data: '0.0.0.0' }, // unspecified stripped
              { type: 1, TTL: 60, data: '224.0.0.1' }, // multicast stripped
              { type: 1, TTL: 60, data: '999.1.2.3' }, // invalid stripped
              { type: 1, TTL: 900, data: '203.0.113.10' },
              { type: 1, TTL: 450, data: '203.0.113.10' }, // duplicate with smaller TTL
              { type: 1, TTL: 1200, data: '198.51.100.7' },
            ],
          }),
        );
      }
      return new Response(
        JSON.stringify({
          Status: 0,
          Answer: [
            { type: 28, TTL: 50, data: '::1' }, // loopback stripped
            { type: 28, TTL: 50, data: '::' }, // unspecified stripped
            { type: 28, TTL: 50, data: 'fc00::1' }, // ULA stripped
            { type: 28, TTL: 50, data: 'fd12:3456::1' }, // ULA stripped
            { type: 28, TTL: 50, data: 'fe80::1' }, // link-local stripped
            { type: 28, TTL: 50, data: 'ff02::1' }, // multicast stripped
            { type: 28, TTL: 50, data: '::ffff:127.0.0.1' }, // IPv4-mapped stripped
            { type: 28, TTL: 50, data: '64:ff9b::10.0.0.1' }, // NAT64 private stripped
            { type: 28, TTL: 50, data: 'not-an-ipv6' }, // invalid stripped
            { type: 28, TTL: 800, data: '2001:DB8::1' },
            { type: 28, TTL: 500, data: '2001:db8::1' }, // duplicate differing only in case
          ],
        }),
      );
    };

    const doh = await queryDohRecords('dual.example.com', { budget, fetchImpl: fakeFetch });
    expect(doh.ok).toBe(true);
    expect(doh.ipv4).toEqual(['203.0.113.10', '198.51.100.7']);
    expect(doh.ipv6).toEqual(['2001:db8::1']);
    expect(doh.minTtlSec).toBe(450); // private/CNAME TTLs excluded
    expect(doh.filteredPrivateCount).toBe(16);
    expect(budget.used).toBe(2);

    // Also verify NODATA with omitted Answer property
    const nodataBudget = new SubrequestBudget(4);
    const nodataDoh = await queryDohRecords('v4only.example.com', {
      budget: nodataBudget,
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.includes('type=AAAA')) {
          return new Response(JSON.stringify({ Status: 0 })); // Answer omitted
        }
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 1, TTL: 600, data: '203.0.113.20' }] }),
        );
      },
    });
    expect(nodataDoh.ok).toBe(true);
    expect(nodataDoh.ipv4).toEqual(['203.0.113.20']);
    expect(nodataDoh.ipv6).toEqual([]);
    expect(nodataDoh.minTtlSec).toBe(600);
  });

  it('falls back from Cloudflare DoH to AliDNS consuming shared budget when primary fails or returns non-2xx/invalid JSON/error status', async () => {
    const budget = new SubrequestBudget(32);
    const requestedUrls: string[] = [];

    const fakeFetch: typeof fetch = async (input) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.startsWith('https://cloudflare-dns.com/dns-query')) {
        return new Response('upstream error', { status: 502 });
      }
      if (url.startsWith('https://dns.alidns.com/resolve')) {
        if (url.includes('type=AAAA')) {
          return new Response(
            JSON.stringify({ Status: 0, Answer: [{ type: 28, TTL: 1800, data: '2606:4700::1' }] }),
          );
        }
        return new Response(JSON.stringify({ Status: 0, Answer: [] }));
      }
      throw new Error(`unexpected URL ${url}`);
    };

    const doh = await queryDohRecords('fallback.example.com', {
      budget,
      fetchImpl: fakeFetch,
    });

    expect(doh.ok).toBe(true);
    expect(doh.endpoint).toBe('https://dns.alidns.com/resolve');
    expect(doh.ipv4).toEqual([]);
    expect(doh.ipv6).toEqual(['2606:4700::1']);
    expect(doh.minTtlSec).toBe(1800);
    expect(budget.used).toBe(4); // 2 for Cloudflare + 2 for AliDNS
    expect(requestedUrls.filter((u) => u.includes('cloudflare-dns.com'))).toHaveLength(2);
    expect(requestedUrls.filter((u) => u.includes('dns.alidns.com'))).toHaveLength(2);

    // Partial failure (A ok, AAAA SERVFAIL) must NOT be treated as A-only; must fall back
    const budget2 = new SubrequestBudget(6);
    const doh2 = await queryDohRecords('partial-fail.example.com', {
      budget: budget2,
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.startsWith('https://cloudflare-dns.com/dns-query')) {
          if (url.includes('type=AAAA')) {
            return new Response(JSON.stringify({ Status: 2 })); // SERVFAIL
          }
          return new Response(
            JSON.stringify({ Status: 0, Answer: [{ type: 1, TTL: 300, data: '203.0.113.10' }] }),
          );
        }
        if (url.includes('type=AAAA')) {
          return new Response(
            JSON.stringify({ Status: 0, Answer: [{ type: 28, TTL: 300, data: '2001:db8::7' }] }),
          );
        }
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 1, TTL: 300, data: '203.0.113.10' }] }),
        );
      },
    });
    expect(doh2.ok).toBe(true);
    expect(doh2.ipv4).toEqual(['203.0.113.10']);
    expect(doh2.ipv6).toEqual(['2001:db8::7']);
    expect(budget2.used).toBe(4);
  });

  it('stops immediately on budget exhaustion before primary or before fallback without sending extra fetches', async () => {
    // Remaining budget = 1 (< 2 required for A+AAAA) -> 0 fetches sent
    const tightBudget = new SubrequestBudget(3);
    expect(tightBudget.consume(2)).toBe(true);
    const spyFetch = vi.fn<typeof fetch>();

    const exhausted = await queryDohRecords('no-budget.example.com', {
      budget: tightBudget,
      fetchImpl: spyFetch,
    });
    expect(exhausted.ok).toBe(false);
    expect(exhausted.budgetExhausted).toBe(true);
    expect(spyFetch).not.toHaveBeenCalled();
    expect(tightBudget.used).toBe(2);

    // Budget = 3: primary consumes 2 and fails, remaining = 1 -> fallback NOT attempted
    const fallbackBudget = new SubrequestBudget(3);
    const urls: string[] = [];
    const res = await queryDohRecords('no-fallback-budget.example.com', {
      budget: fallbackBudget,
      fetchImpl: async (input) => {
        urls.push(String(input));
        throw new Error('primary network down');
      },
    });
    expect(res.ok).toBe(false);
    expect(res.budgetExhausted).toBe(true);
    expect(fallbackBudget.used).toBe(2);
    expect(urls.every((u) => u.startsWith('https://cloudflare-dns.com/dns-query'))).toBe(true);
  });

  it('validates DoH endpoint URLs safely (https only, public hostnames) without spending budget on invalid endpoints', async () => {
    const budget = new SubrequestBudget(10);
    const seen: string[] = [];
    const res = await queryDohRecords('safe.example.com', {
      endpoints: [
        'http://cloudflare-dns.com/dns-query', // non-HTTPS rejected
        'https://127.0.0.1/dns-query', // loopback rejected
        'https://localhost/dns-query', // internal rejected
        'https://user:pass@cloudflare-dns.com/dns-query', // credentials rejected
        'not-a-url', // malformed rejected
        'https://dns.alidns.com/resolve', // valid fallback used
      ],
      budget,
      fetchImpl: async (input) => {
        seen.push(String(input));
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 1, TTL: 600, data: '203.0.113.5' }] }),
        );
      },
    });

    expect(res.ok).toBe(true);
    expect(res.endpoint).toBe('https://dns.alidns.com/resolve');
    expect(budget.used).toBe(2);
    expect(seen).toHaveLength(2);
    expect(seen.every((u) => u.startsWith('https://dns.alidns.com/resolve'))).toBe(true);

    // All invalid endpoints -> 0 budget consumed
    const emptyBudget = new SubrequestBudget(10);
    const badRes = await queryDohRecords('safe.example.com', {
      endpoints: ['http://example.com/dns-query', 'https://10.0.0.1/dns-query'],
      budget: emptyBudget,
      fetchImpl: async () => {
        throw new Error('should not be called');
      },
    });
    expect(badRes.ok).toBe(false);
    expect(emptyBudget.used).toBe(0);
  });

  it('enforces DoH request timeout and falls back cleanly when primary hangs', async () => {
    const budget = new SubrequestBudget(10);
    const res = await queryDohRecords('slow-primary.example.com', {
      budget,
      timeoutMs: 30,
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.startsWith('https://cloudflare-dns.com/dns-query')) {
          // Simulate hanging fetch that ignores AbortSignal
          return new Promise<Response>(() => {});
        }
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 1, TTL: 600, data: '203.0.113.44' }] }),
        );
      },
    });

    expect(res.ok).toBe(true);
    expect(res.endpoint).toBe('https://dns.alidns.com/resolve');
    expect(res.ipv4).toEqual(['203.0.113.44']);
    expect(budget.used).toBe(4);
  });

  it('clamps TTL to [300, 86400] and applies default 21600s when minTtlSec is null', () => {
    const now = 10_000_000;
    const low = resolveNodeIpProtocolFromDoh(
      { host: 'a.example.com', name: 'A', tags: [], ipVersionOverride: 'auto' },
      { ok: true, ipv4: ['203.0.113.1'], ipv6: [], minTtlSec: 0 },
      now,
    );
    expect(low.ttlExpiresAt - now).toBe(300_000);

    const high = resolveNodeIpProtocolFromDoh(
      { host: 'a.example.com', name: 'A', tags: [], ipVersionOverride: 'auto' },
      { ok: true, ipv4: ['203.0.113.1'], ipv6: [], minTtlSec: 172_800 },
      now,
    );
    expect(high.ttlExpiresAt - now).toBe(86_400_000);

    const fallbackDefault = resolveNodeIpProtocolFromDoh(
      { host: 'a.example.com', name: 'A', tags: [], ipVersionOverride: 'auto' },
      { ok: true, ipv4: ['203.0.113.1'], ipv6: [], minTtlSec: null },
      now,
    );
    expect(fallbackDefault.ttlExpiresAt - now).toBe(21_600_000);

    const customDefaultClamped = resolveNodeIpProtocolFromDoh(
      { host: 'a.example.com', name: 'A', tags: [], ipVersionOverride: 'auto' },
      { ok: true, ipv4: ['203.0.113.1'], ipv6: [], minTtlSec: null },
      now,
      999_999,
    );
    expect(customDefaultClamped.ttlExpiresAt - now).toBe(86_400_000);
  });

  it('handles Layer 1 literal IPs, Layer 4 manual overrides (preserving DoH IPs), Layer 2/3 dual-stack disambiguation, and DoH failure fallback', () => {
    const now = 5_000_000;

    // Layer 1: Literal IPv4 and IPv6
    const litV4 = resolveNodeIpProtocolFromDoh(
      { host: '203.0.113.8', name: '香港-v6', tags: [], ipVersionOverride: 'auto' },
      { ok: false, ipv4: [], ipv6: [], minTtlSec: null },
      now,
    );
    expect(litV4).toMatchObject({
      detectedIpProtocol: 'ipv4',
      ipProtocolSource: 'literal',
      ipv4Addresses: ['203.0.113.8'],
      ipv6Addresses: [],
      conflictWarning: null,
    });

    const litV6 = resolveNodeIpProtocolFromDoh(
      { host: '[2001:DB8::42]', name: '东京-01', tags: [], ipVersionOverride: 'auto' },
      { ok: false, ipv4: [], ipv6: [], minTtlSec: null },
      now,
    );
    expect(litV6).toMatchObject({
      detectedIpProtocol: 'ipv6',
      ipProtocolSource: 'literal',
      ipv4Addresses: [],
      ipv6Addresses: ['2001:db8::42'],
      conflictWarning: null,
    });

    // Layer 4: Manual override preserves DoH-resolved IPs and TTL
    const manualV6 = resolveNodeIpProtocolFromDoh(
      { host: 'dual.example.com', name: 'Node', tags: [], ipVersionOverride: 'ipv6' },
      { ok: true, ipv4: ['203.0.113.1'], ipv6: ['2001:db8::1'], minTtlSec: 1200 },
      now,
    );
    expect(manualV6).toMatchObject({
      detectedIpProtocol: 'ipv6',
      ipProtocolSource: 'manual_override',
      ipv4Addresses: ['203.0.113.1'],
      ipv6Addresses: ['2001:db8::1'],
      conflictWarning: null,
    });
    expect(manualV6.ttlExpiresAt - now).toBe(1_200_000);

    const manualDual = resolveNodeIpProtocolFromDoh(
      { host: 'dual.example.com', name: 'Node', tags: [], ipVersionOverride: 'dual' },
      { ok: true, ipv4: ['203.0.113.1'], ipv6: ['2001:db8::1'], minTtlSec: 1200 },
      now,
    );
    expect(manualDual.detectedIpProtocol).toBe('dual_stack');
    expect(manualDual.ipProtocolSource).toBe('manual_override');

    // Layer 2 + Layer 3 dual-stack disambiguation
    const dualPlain = resolveNodeIpProtocolFromDoh(
      { host: 'dev6.example.com', name: 'srv60', tags: [], ipVersionOverride: 'auto' },
      { ok: true, ipv4: ['203.0.113.1'], ipv6: ['2001:db8::1'], minTtlSec: 600 },
      now,
    );
    expect(dualPlain).toMatchObject({
      detectedIpProtocol: 'dual_stack',
      ipProtocolSource: 'dns_dual_stack',
      conflictWarning: null,
    });

    const dualHintV6 = resolveNodeIpProtocolFromDoh(
      { host: 'dual.example.com', name: '东京-v6', tags: [], ipVersionOverride: 'auto' },
      { ok: true, ipv4: ['203.0.113.1'], ipv6: ['2001:db8::1'], minTtlSec: 600 },
      now,
    );
    expect(dualHintV6).toMatchObject({
      detectedIpProtocol: 'ipv6',
      ipProtocolSource: 'dns_dual_stack',
      ipv4Addresses: ['203.0.113.1'],
      ipv6Addresses: ['2001:db8::1'],
      conflictWarning: null,
    });

    const dualHintV4 = resolveNodeIpProtocolFromDoh(
      { host: 'dual.example.com', name: '东京', tags: ['ipv4'], ipVersionOverride: 'auto' },
      { ok: true, ipv4: ['203.0.113.1'], ipv6: ['2001:db8::1'], minTtlSec: 600 },
      now,
    );
    expect(dualHintV4).toMatchObject({
      detectedIpProtocol: 'ipv4',
      ipProtocolSource: 'dns_dual_stack',
      conflictWarning: null,
    });

    // Pure AAAA with v4 hint -> locks to ipv6 with conflict warning
    const aaaaWithV4Hint = resolveNodeIpProtocolFromDoh(
      { host: 'v4.example.com', name: '日本-v4', tags: [], ipVersionOverride: 'auto' },
      { ok: true, ipv4: [], ipv6: ['2001:db8::5'], minTtlSec: 600 },
      now,
    );
    expect(aaaaWithV4Hint.detectedIpProtocol).toBe('ipv6');
    expect(aaaaWithV4Hint.ipProtocolSource).toBe('dns_aaaa_only');
    expect(aaaaWithV4Hint.conflictWarning).toBeTruthy();

    // DoH failure fallback to Layer 3 heuristic vs unknown
    const failWithV6Hint = resolveNodeIpProtocolFromDoh(
      { host: 'v6.example.com', name: '香港-v6', tags: [], ipVersionOverride: 'auto' },
      { ok: false, ipv4: [], ipv6: [], minTtlSec: null, error: 'DNS NXDOMAIN (status=3)' },
      now,
    );
    expect(failWithV6Hint.detectedIpProtocol).toBe('ipv6');
    expect(failWithV6Hint.ipProtocolSource).toBe('heuristic_v6');
    expect(failWithV6Hint.conflictWarning).toBeTruthy();
    expect(failWithV6Hint.ttlExpiresAt - now).toBe(300_000);

    const failWithV4Hint = resolveNodeIpProtocolFromDoh(
      { host: 'hk.example.com', name: '香港-v4', tags: [], ipVersionOverride: 'auto' },
      { ok: false, ipv4: [], ipv6: [], minTtlSec: null, error: 'timeout' },
      now,
    );
    expect(failWithV4Hint.detectedIpProtocol).toBe('ipv4');
    expect(failWithV4Hint.ipProtocolSource).toBe('heuristic_v4');
    expect(failWithV4Hint.conflictWarning).toBeTruthy();

    const failNoHint = resolveNodeIpProtocolFromDoh(
      { host: 'opaque.example.com', name: '新加坡01', tags: [], ipVersionOverride: 'auto' },
      { ok: false, ipv4: [], ipv6: [], minTtlSec: null, error: 'timeout' },
      now,
    );
    expect(failNoHint.detectedIpProtocol).toBe('unknown');
    expect(failNoHint.ipProtocolSource).toBe('unknown');
    expect(failNoHint.conflictWarning).toBeTruthy();
    expect(failNoHint.ttlExpiresAt - now).toBe(300_000);

    // Zero public records (e.g. all private IPs stripped) -> fallback to heuristic / unknown with warning
    const zeroPublic = resolveNodeIpProtocolFromDoh(
      { host: 'internal.example.com', name: '节点A', tags: [], ipVersionOverride: 'auto' },
      { ok: true, ipv4: [], ipv6: [], minTtlSec: null, filteredPrivateCount: 2 },
      now,
    );
    expect(zeroPublic.detectedIpProtocol).toBe('unknown');
    expect(zeroPublic.ipProtocolSource).toBe('unknown');
    expect(zeroPublic.conflictWarning).toBeTruthy();
  });

  it('resolves effective IP versions across manual overrides, dual-stack policies, heuristic disambiguation, and unknown protection', () => {
    const base = {
      host: 'dual.example.com',
      name: '东京01',
      tags: [] as string[],
      ipVersionOverride: 'auto' as const,
      detectedIpProtocol: 'dual_stack' as const,
      ipProtocolSource: 'dns_dual_stack' as const,
    };

    // Dual-stack policies when no hint
    expect(resolveEffectiveIpVersions(base, 'dual_both')).toEqual([4, 6]);
    expect(resolveEffectiveIpVersions(base, 'prefer_ipv4')).toEqual([4]);
    expect(resolveEffectiveIpVersions(base, 'prefer_ipv6')).toEqual([6]);

    // Dual-stack disambiguation via Layer 3 word-boundary hints
    expect(resolveEffectiveIpVersions({ ...base, name: '东京-v6' }, 'prefer_ipv4')).toEqual([6]);
    expect(resolveEffectiveIpVersions({ ...base, name: '东京-v4' }, 'prefer_ipv6')).toEqual([4]);
    expect(resolveEffectiveIpVersions({ ...base, name: 'dev6' }, 'dual_both')).toEqual([4, 6]);

    // Manual overrides always win (even over unknown or mismatched detected protocol)
    expect(
      resolveEffectiveIpVersions(
        { ...base, detectedIpProtocol: 'unknown', ipProtocolSource: 'unknown', ipVersionOverride: 'ipv4' },
        'prefer_ipv6',
      ),
    ).toEqual([4]);
    expect(
      resolveEffectiveIpVersions(
        { ...base, detectedIpProtocol: 'ipv4', ipProtocolSource: 'dns_a_only', ipVersionOverride: 'ipv6' },
        'prefer_ipv4',
      ),
    ).toEqual([6]);
    expect(
      resolveEffectiveIpVersions(
        { ...base, detectedIpProtocol: 'ipv4', ipProtocolSource: 'dns_a_only', ipVersionOverride: 'dual' },
        'prefer_ipv4',
      ),
    ).toEqual([4, 6]);

    // Pure A / Pure AAAA locked regardless of dualStackPolicy or conflicting name hint
    expect(
      resolveEffectiveIpVersions(
        {
          host: 'v6.example.com',
          name: '香港-v6',
          tags: [],
          ipVersionOverride: 'auto',
          detectedIpProtocol: 'ipv4',
          ipProtocolSource: 'dns_a_only',
        },
        'prefer_ipv6',
      ),
    ).toEqual([4]);
    expect(
      resolveEffectiveIpVersions(
        {
          host: 'v4.example.com',
          name: '香港-v4',
          tags: [],
          ipVersionOverride: 'auto',
          detectedIpProtocol: 'ipv6',
          ipProtocolSource: 'dns_aaaa_only',
        },
        'prefer_ipv4',
      ),
    ).toEqual([6]);

    // Strict unknown protection: never silently fall back to IPv4
    for (const policy of ['dual_both', 'prefer_ipv4', 'prefer_ipv6'] as const) {
      expect(
        resolveEffectiveIpVersions(
          {
            host: 'pending.example.com',
            name: '香港-v6',
            tags: ['v4'],
            ipVersionOverride: 'auto',
            detectedIpProtocol: 'unknown',
            ipProtocolSource: 'unknown',
          },
          policy,
        ),
      ).toEqual([]);
    }
  });

  it('rejects redirects, non-JSON bodies, oversized payloads, and NXDOMAIN cleanly, and honors AbortSignal without wasting fallback budget', async () => {
    // 302 redirect on primary -> falls back to secondary
    const redirectBudget = new SubrequestBudget(6);
    const redirectRes = await queryDohRecords('redirect.example.com', {
      budget: redirectBudget,
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.startsWith('https://cloudflare-dns.com/dns-query')) {
          return new Response(null, {
            status: 302,
            headers: { location: 'https://127.0.0.1/evil' },
          });
        }
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 1, TTL: 400, data: '203.0.113.99' }] }),
        );
      },
    });
    expect(redirectRes.ok).toBe(true);
    expect(redirectRes.endpoint).toBe('https://dns.alidns.com/resolve');
    expect(redirectRes.ipv4).toEqual(['203.0.113.99']);
    expect(redirectBudget.used).toBe(4);

    // Non-JSON body on primary -> falls back to secondary
    const nonJsonBudget = new SubrequestBudget(6);
    const nonJsonRes = await queryDohRecords('badjson.example.com', {
      budget: nonJsonBudget,
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.startsWith('https://cloudflare-dns.com/dns-query')) {
          return new Response('<html>bad gateway</html>', { status: 200 });
        }
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 28, TTL: 500, data: '2001:db8::88' }] }),
        );
      },
    });
    expect(nonJsonRes.ok).toBe(true);
    expect(nonJsonRes.ipv6).toEqual(['2001:db8::88']);
    expect(nonJsonBudget.used).toBe(4);

    // Oversized body (> 64 KiB) rejected and falls back
    const bigBudget = new SubrequestBudget(6);
    const bigRes = await queryDohRecords('big.example.com', {
      budget: bigBudget,
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.startsWith('https://cloudflare-dns.com/dns-query')) {
          return new Response('x'.repeat(70 * 1024), { status: 200 });
        }
        return new Response(
          JSON.stringify({ Status: 0, Answer: [{ type: 1, TTL: 300, data: '203.0.113.77' }] }),
        );
      },
    });
    expect(bigRes.ok).toBe(true);
    expect(bigRes.ipv4).toEqual(['203.0.113.77']);
    expect(bigBudget.used).toBe(4);

    // NXDOMAIN across all endpoints -> ok: false
    const nxBudget = new SubrequestBudget(6);
    const nxRes = await queryDohRecords('nonexistent.example.com', {
      budget: nxBudget,
      fetchImpl: async () => new Response(JSON.stringify({ Status: 3 })),
    });
    expect(nxRes.ok).toBe(false);
    expect(nxRes.ipv4).toEqual([]);
    expect(nxRes.ipv6).toEqual([]);
    expect(nxRes.minTtlSec).toBeNull();
    expect(nxRes.error).toContain('NXDOMAIN');
    expect(nxBudget.used).toBe(4);

    // Pre-aborted AbortSignal -> 0 budget consumed, 0 fetches
    const preAbort = new AbortController();
    preAbort.abort(new Error('cancelled'));
    const preAbortBudget = new SubrequestBudget(6);
    const spyFetch = vi.fn<typeof fetch>();
    const preAbortRes = await queryDohRecords('abort.example.com', {
      budget: preAbortBudget,
      signal: preAbort.signal,
      fetchImpl: spyFetch,
    });
    expect(preAbortRes.ok).toBe(false);
    expect(preAbortBudget.used).toBe(0);
    expect(spyFetch).not.toHaveBeenCalled();

    // Mid-flight AbortSignal -> stops immediately without trying fallback AliDNS
    const midAbort = new AbortController();
    const midBudget = new SubrequestBudget(6);
    const seenMid: string[] = [];
    const midRes = await queryDohRecords('abort-mid.example.com', {
      budget: midBudget,
      signal: midAbort.signal,
      fetchImpl: async (input) => {
        seenMid.push(String(input));
        midAbort.abort(new Error('caller cancelled'));
        return new Promise<Response>(() => {});
      },
    });
    expect(midRes.ok).toBe(false);
    expect(midBudget.used).toBe(2);
    expect(seenMid.every((u) => u.startsWith('https://cloudflare-dns.com/dns-query'))).toBe(true);
  });

  it('handles literal IPs, invalid hostnames, manual override mismatch warnings, and ssrf.isPrivateOrReservedIp', async () => {
    const budget = new SubrequestBudget(10);
    const spyFetch = vi.fn<typeof fetch>();

    const litV4Res = await queryDohRecords('203.0.113.10', { budget, fetchImpl: spyFetch });
    expect(litV4Res).toMatchObject({ ok: true, ipv4: ['203.0.113.10'], ipv6: [], minTtlSec: null });

    const litV6Res = await queryDohRecords('[2001:DB8::9]', { budget, fetchImpl: spyFetch });
    expect(litV6Res).toMatchObject({ ok: true, ipv4: [], ipv6: ['2001:db8::9'], minTtlSec: null });

    const badHostRes = await queryDohRecords('not a valid/host', { budget, fetchImpl: spyFetch });
    expect(badHostRes.ok).toBe(false);

    expect(budget.used).toBe(0);
    expect(spyFetch).not.toHaveBeenCalled();

    // Manual override ipv6 on A-only domain preserves A record and reports conflict warning
    const overrideMismatch = resolveNodeIpProtocolFromDoh(
      { host: 'aonly.example.com', name: 'Node', tags: [], ipVersionOverride: 'ipv6' },
      { ok: true, ipv4: ['203.0.113.5'], ipv6: [], minTtlSec: 600 },
      1_000_000,
    );
    expect(overrideMismatch).toMatchObject({
      detectedIpProtocol: 'ipv6',
      ipProtocolSource: 'manual_override',
      ipv4Addresses: ['203.0.113.5'],
      ipv6Addresses: [],
    });
    expect(overrideMismatch.conflictWarning).toContain('A 记录');

    // Direct isPrivateOrReservedIp checks reusing ssrf.ts rules
    expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('10.1.2.3')).toBe(true);
    expect(isPrivateOrReservedIp('172.16.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('192.168.1.1')).toBe(true);
    expect(isPrivateOrReservedIp('100.64.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('169.254.169.254')).toBe(true);
    expect(isPrivateOrReservedIp('::1')).toBe(true);
    expect(isPrivateOrReservedIp('fc00::1')).toBe(true);
    expect(isPrivateOrReservedIp('fe80::1')).toBe(true);
    expect(isPrivateOrReservedIp('::ffff:127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('64:ff9b::10.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('203.0.113.10')).toBe(false);
    expect(isPrivateOrReservedIp('2001:db8::9')).toBe(false);
    expect(isPrivateOrReservedIp('not-an-ip')).toBe(false);
  });
});

