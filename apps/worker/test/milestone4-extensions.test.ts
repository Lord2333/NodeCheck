import { NormalizedObservationSchema } from '@nodecheck/shared';
import { env } from 'cloudflare:workers';
import { eq } from 'drizzle-orm';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createApiApp } from '../src/api/app';
import { archiveExpiredMaintenanceData } from '../src/archive/r2';
import { createDb } from '../src/db/client';
import {
  adminSessions,
  appSettings,
  nodeBatchSummaries,
  probeObservations,
  providerAccounts,
} from '../src/db/schema';
import {
  sendNotificationToChannel,
  type NotificationMessage,
} from '../src/notifications/channels';
import {
  getProviderAdapter,
  providerAccountCredentialsAad,
} from '../src/providers/registry';
import { TcpTestAdapter } from '../src/providers/tcptest';
import { ProviderError } from '../src/providers/types';
import { DAY_MS, runDailyMaintenance } from '../src/scheduler/maintenance';
import {
  clearCfAccessJwksCache,
  verifyCfAccessJwt,
  type CfAccessJwksDocument,
  type CfAccessJwksFetcher,
} from '../src/security/cf-access';
import { encryptSecret, sha256Hex } from '../src/security/crypto';
import { applyInitialMigration } from './helpers/migrate';

const ORIGIN = 'https://nodecheck.example.com';

// ---------------------------------------------------------------------------
// Test Helpers: WebCrypto RS256 Keypair & JWT Builder
// ---------------------------------------------------------------------------

interface TestRsaKeyPair {
  kid: string;
  privateKey: CryptoKey;
  publicJwk: JsonWebKey & { kid: string; alg: string; use: string };
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function jsonToBase64Url(obj: unknown): string {
  return bytesToBase64Url(new TextEncoder().encode(JSON.stringify(obj)));
}

async function generateTestRsaKeyPair(kid: string): Promise<TestRsaKeyPair> {
  const pair = (await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;

  const exportedPub = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;
  return {
    kid,
    privateKey: pair.privateKey,
    publicJwk: {
      kty: exportedPub.kty ?? 'RSA',
      n: exportedPub.n,
      e: exportedPub.e,
      kid,
      alg: 'RS256',
      use: 'sig',
    },
  };
}

async function signRs256Jwt(
  keyPair: TestRsaKeyPair,
  payload: Record<string, unknown>,
  headerOverride?: Record<string, unknown>,
): Promise<string> {
  const header = {
    alg: 'RS256',
    typ: 'JWT',
    kid: keyPair.kid,
    ...(headerOverride ?? {}),
  };
  const headerPart = jsonToBase64Url(header);
  const payloadPart = jsonToBase64Url(payload);
  const signingInput = `${headerPart}.${payloadPart}`;
  const sigBuf = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    keyPair.privateKey,
    new TextEncoder().encode(signingInput),
  );
  const sigPart = bytesToBase64Url(new Uint8Array(sigBuf));
  return `${signingInput}.${sigPart}`;
}

async function resetTables(): Promise<void> {
  await applyInitialMigration(env.DB);
  await env.DB.batch([
    env.DB.prepare('DELETE FROM probe_observations'),
    env.DB.prepare('DELETE FROM node_batch_summaries'),
    env.DB.prepare('DELETE FROM node_daily_stats'),
    env.DB.prepare('DELETE FROM admin_sessions'),
    env.DB.prepare('DELETE FROM app_settings'),
    env.DB.prepare('DELETE FROM provider_accounts'),
  ]);
}

interface StoredR2Object {
  key: string;
  body: string;
  httpMetadata?: R2HTTPMetadata;
  customMetadata?: Record<string, string>;
}

function createMockR2Bucket(): {
  bucket: R2Bucket;
  objects: Map<string, StoredR2Object>;
  putCalls: string[];
} {
  const objects = new Map<string, StoredR2Object>();
  const putCalls: string[] = [];

  const bucket = {
    async put(
      key: string,
      value: string | ArrayBuffer | ArrayBufferView | ReadableStream | Blob | null,
      options?: R2PutOptions,
    ): Promise<R2Object> {
      let bodyText = '';
      if (typeof value === 'string') {
        bodyText = value;
      } else if (value instanceof ArrayBuffer) {
        bodyText = new TextDecoder().decode(new Uint8Array(value));
      } else if (ArrayBuffer.isView(value)) {
        bodyText = new TextDecoder().decode(
          new Uint8Array(value.buffer, value.byteOffset, value.byteLength),
        );
      }
      putCalls.push(key);
      objects.set(key, {
        key,
        body: bodyText,
        httpMetadata: options?.httpMetadata as R2HTTPMetadata | undefined,
        customMetadata: options?.customMetadata,
      });
      return {
        key,
        version: 'v1',
        size: bodyText.length,
        etag: 'etag_mock',
        httpEtag: '"etag_mock"',
        checksums: {},
        uploaded: new Date(),
        storageClass: 'Standard',
        writeHttpMetadata: () => {},
      } as unknown as R2Object;
    },
  } as unknown as R2Bucket;

  return { bucket, objects, putCalls };
}

// ---------------------------------------------------------------------------
// 1. Brief-pinned Baseline Assertions
// ---------------------------------------------------------------------------

describe('Milestone 4 extensions', () => {
  it('rejects spoofed Cf-Access-Authenticated-User-Email header without valid JWT signature', async () => {
    const req = new Request('https://app.example/api/v1/dashboard/summary', {
      headers: { 'Cf-Access-Authenticated-User-Email': 'admin@example.com' },
    });
    const res = await verifyCfAccessJwt(req, {
      mode: 'sso_bypass',
      teamDomain: 'team.cloudflareaccess.com',
      aud: 'aud_1',
      allowedEmails: ['admin@example.com'],
    });
    expect(res.valid).toBe(false);
  });

  it('exposes TcpTestAdapter capabilities with per_probe_credit billingModel', () => {
    const adapter = new TcpTestAdapter({ apiKey: 'tcpt_key' });
    expect(adapter.getCapabilities()).toMatchObject({
      supportsTcpPing: true,
      supportsIcmpPing: true,
      billingModel: 'per_probe_credit',
    });
  });
});

// ---------------------------------------------------------------------------
// 2. Cloudflare Access JWT Verification + API App Integration
// ---------------------------------------------------------------------------

describe('Cloudflare Access JWT verification (RS256 + JWKS + API integration)', () => {
  const TEAM_DOMAIN = 'team.cloudflareaccess.com';
  const AUD = 'aud_nodecheck_prod_123';

  beforeEach(() => {
    clearCfAccessJwksCache();
  });

  it('verifies valid RS256 JWT from Cf-Access-Jwt-Assertion header and CF_Authorization cookie', async () => {
    const key1 = await generateTestRsaKeyPair('kid_1');
    const nowSec = Math.floor(Date.now() / 1000);
    const jwks: CfAccessJwksDocument = { keys: [key1.publicJwk] };
    const fetcher: CfAccessJwksFetcher = vi.fn(async () => jwks);

    const token = await signRs256Jwt(key1, {
      iss: `https://${TEAM_DOMAIN}`,
      aud: [AUD],
      sub: 'user_sub_01',
      email: 'Admin@Example.com',
      iat: nowSec - 10,
      nbf: nowSec - 10,
      exp: nowSec + 300,
    });

    const headerReq = new Request(`${ORIGIN}/api/v1/auth/me`, {
      headers: { 'Cf-Access-Jwt-Assertion': token },
    });
    const headerRes = await verifyCfAccessJwt(
      headerReq,
      {
        mode: 'sso_bypass',
        teamDomain: TEAM_DOMAIN,
        aud: AUD,
        allowedEmails: ['admin@example.com'],
      },
      fetcher,
    );
    expect(headerRes).toMatchObject({
      valid: true,
      email: 'Admin@Example.com',
      subject: 'user_sub_01',
    });

    const cookieReq = new Request(`${ORIGIN}/api/v1/auth/me`, {
      headers: { Cookie: `other=1; CF_Authorization=${token}; nc_session=abc` },
    });
    const cookieRes = await verifyCfAccessJwt(
      cookieReq,
      {
        mode: 'dual_layer',
        teamDomain: `https://${TEAM_DOMAIN}/`,
        aud: AUD,
        allowedEmails: [],
      },
      fetcher,
    );
    expect(cookieRes).toMatchObject({
      valid: true,
      email: 'Admin@Example.com',
      subject: 'user_sub_01',
    });
  });

  it('rejects tampered signature, tampered payload, alg:none, alg:HS256, expired exp, future nbf, wrong aud/iss, and mode:off', async () => {
    const key1 = await generateTestRsaKeyPair('kid_sec');
    const nowSec = Math.floor(Date.now() / 1000);
    const jwks: CfAccessJwksDocument = { keys: [key1.publicJwk] };
    const fetcher = vi.fn<CfAccessJwksFetcher>(async () => jwks);

    const validJwt = await signRs256Jwt(key1, {
      iss: `https://${TEAM_DOMAIN}`,
      aud: AUD,
      sub: 'sub_1',
      email: 'admin@example.com',
      exp: nowSec + 600,
    });
    const [hPart, pPart, sPart] = validJwt.split('.');

    // 1. Tampered signature
    const badSigChar = sPart![0] === 'A' ? 'B' : 'A';
    const tamperedSig = `${hPart}.${pPart}.${badSigChar}${sPart!.slice(1)}`;
    const tamperedSigRes = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, {
        headers: { 'Cf-Access-Jwt-Assertion': tamperedSig },
      }),
      { mode: 'dual_layer', teamDomain: TEAM_DOMAIN, aud: AUD },
      fetcher,
    );
    expect(tamperedSigRes.valid).toBe(false);

    // 2. Tampered payload
    const forgedPayload = jsonToBase64Url({
      iss: `https://${TEAM_DOMAIN}`,
      aud: AUD,
      sub: 'sub_1',
      email: 'superadmin@example.com',
      exp: nowSec + 600,
    });
    const tamperedPayloadRes = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, {
        headers: { 'Cf-Access-Jwt-Assertion': `${hPart}.${forgedPayload}.${sPart}` },
      }),
      { mode: 'dual_layer', teamDomain: TEAM_DOMAIN, aud: AUD },
      fetcher,
    );
    expect(tamperedPayloadRes.valid).toBe(false);

    // 3. alg: none (must be rejected BEFORE fetching JWKS)
    const noFetchSpy = vi.fn<CfAccessJwksFetcher>(async () => jwks);
    const algNoneJwt = `${jsonToBase64Url({ alg: 'none', typ: 'JWT' })}.${pPart}.`;
    const algNoneRes = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, {
        headers: { 'Cf-Access-Jwt-Assertion': algNoneJwt },
      }),
      { mode: 'dual_layer', teamDomain: TEAM_DOMAIN, aud: AUD },
      noFetchSpy,
    );
    expect(algNoneRes.valid).toBe(false);
    expect(noFetchSpy).not.toHaveBeenCalled();

    // 4. alg: HS256 rejected BEFORE fetching JWKS
    const algHs256Jwt = `${jsonToBase64Url({ alg: 'HS256', typ: 'JWT', kid: 'kid_sec' })}.${pPart}.${sPart}`;
    const algHs256Res = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, {
        headers: { 'Cf-Access-Jwt-Assertion': algHs256Jwt },
      }),
      { mode: 'dual_layer', teamDomain: TEAM_DOMAIN, aud: AUD },
      noFetchSpy,
    );
    expect(algHs256Res.valid).toBe(false);
    expect(noFetchSpy).not.toHaveBeenCalled();

    // 5. Expired JWT (beyond clock skew)
    const expiredJwt = await signRs256Jwt(key1, {
      iss: `https://${TEAM_DOMAIN}`,
      aud: AUD,
      sub: 'sub_1',
      email: 'admin@example.com',
      exp: nowSec - 300,
    });
    const expiredRes = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, {
        headers: { 'Cf-Access-Jwt-Assertion': expiredJwt },
      }),
      { mode: 'dual_layer', teamDomain: TEAM_DOMAIN, aud: AUD },
      fetcher,
    );
    expect(expiredRes.valid).toBe(false);

    // 6. Future nbf (beyond clock skew)
    const futureNbfJwt = await signRs256Jwt(key1, {
      iss: `https://${TEAM_DOMAIN}`,
      aud: AUD,
      sub: 'sub_1',
      email: 'admin@example.com',
      nbf: nowSec + 300,
      exp: nowSec + 900,
    });
    const nbfRes = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, {
        headers: { 'Cf-Access-Jwt-Assertion': futureNbfJwt },
      }),
      { mode: 'dual_layer', teamDomain: TEAM_DOMAIN, aud: AUD },
      fetcher,
    );
    expect(nbfRes.valid).toBe(false);

    // 7. Wrong aud
    const wrongAudJwt = await signRs256Jwt(key1, {
      iss: `https://${TEAM_DOMAIN}`,
      aud: 'aud_other_app',
      sub: 'sub_1',
      email: 'admin@example.com',
      exp: nowSec + 300,
    });
    const wrongAudRes = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, {
        headers: { 'Cf-Access-Jwt-Assertion': wrongAudJwt },
      }),
      { mode: 'dual_layer', teamDomain: TEAM_DOMAIN, aud: AUD },
      fetcher,
    );
    expect(wrongAudRes.valid).toBe(false);

    // 8. Wrong iss
    const wrongIssJwt = await signRs256Jwt(key1, {
      iss: 'https://attacker.cloudflareaccess.com',
      aud: AUD,
      sub: 'sub_1',
      email: 'admin@example.com',
      exp: nowSec + 300,
    });
    const wrongIssRes = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, {
        headers: { 'Cf-Access-Jwt-Assertion': wrongIssJwt },
      }),
      { mode: 'dual_layer', teamDomain: TEAM_DOMAIN, aud: AUD },
      fetcher,
    );
    expect(wrongIssRes.valid).toBe(false);

    // 9. mode: 'off'
    const offRes = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, {
        headers: { 'Cf-Access-Jwt-Assertion': validJwt },
      }),
      { mode: 'off', teamDomain: TEAM_DOMAIN, aud: AUD },
      noFetchSpy,
    );
    expect(offRes.valid).toBe(false);
    expect(noFetchSpy).not.toHaveBeenCalled();
  });

  it('enforces sso_bypass email allowlist and rejects empty allowlist or unlisted email', async () => {
    const key1 = await generateTestRsaKeyPair('kid_allow');
    const nowSec = Math.floor(Date.now() / 1000);
    const fetcher: CfAccessJwksFetcher = async () => ({ keys: [key1.publicJwk] });

    const token = await signRs256Jwt(key1, {
      iss: `https://${TEAM_DOMAIN}`,
      aud: AUD,
      sub: 'sub_guest',
      email: 'intruder@example.com',
      exp: nowSec + 300,
    });

    const emptyAllowlistRes = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, {
        headers: { 'Cf-Access-Jwt-Assertion': token },
      }),
      { mode: 'sso_bypass', teamDomain: TEAM_DOMAIN, aud: AUD, allowedEmails: [] },
      fetcher,
    );
    expect(emptyAllowlistRes.valid).toBe(false);

    const unlistedRes = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, {
        headers: { 'Cf-Access-Jwt-Assertion': token },
      }),
      { mode: 'sso_bypass', teamDomain: TEAM_DOMAIN, aud: AUD, allowedEmails: ['ops@example.com'] },
      fetcher,
    );
    expect(unlistedRes.valid).toBe(false);
  });

  it('caches JWKS per teamDomain and performs at most one cache refresh on unseen kid (key rotation)', async () => {
    const key1 = await generateTestRsaKeyPair('kid_rot_1');
    const key2 = await generateTestRsaKeyPair('kid_rot_2');
    const nowSec = Math.floor(Date.now() / 1000);

    let activeKeys = [key1.publicJwk];
    const fetcher = vi.fn<CfAccessJwksFetcher>(async (url) => {
      expect(url).toBe(`https://${TEAM_DOMAIN}/cdn-cgi/access/certs`);
      return { keys: [...activeKeys] };
    });

    const token1 = await signRs256Jwt(key1, {
      iss: `https://${TEAM_DOMAIN}`,
      aud: AUD,
      sub: 'sub_1',
      email: 'ops@example.com',
      exp: nowSec + 300,
    });
    const token2 = await signRs256Jwt(key2, {
      iss: `https://${TEAM_DOMAIN}`,
      aud: AUD,
      sub: 'sub_1',
      email: 'ops@example.com',
      exp: nowSec + 300,
    });

    const cfg = {
      mode: 'sso_bypass' as const,
      teamDomain: TEAM_DOMAIN,
      aud: AUD,
      allowedEmails: ['ops@example.com'],
    };

    // First verify fetches JWKS
    const r1 = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, { headers: { 'Cf-Access-Jwt-Assertion': token1 } }),
      cfg,
      fetcher,
    );
    expect(r1.valid).toBe(true);
    expect(fetcher).toHaveBeenCalledTimes(1);

    // Second verify with same kid hits cache (no extra fetch)
    const r2 = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, { headers: { 'Cf-Access-Jwt-Assertion': token1 } }),
      cfg,
      fetcher,
    );
    expect(r2.valid).toBe(true);
    expect(fetcher).toHaveBeenCalledTimes(1);

    // Cloudflare rotates keys -> unseen kid triggers exactly 1 refresh
    const importSpy = vi.spyOn(crypto.subtle, 'importKey');
    activeKeys = [key1.publicJwk, key2.publicJwk];
    const r3 = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, { headers: { 'Cf-Access-Jwt-Assertion': token2 } }),
      cfg,
      fetcher,
      { nowSec },
    );
    expect(r3.valid).toBe(true);
    expect(fetcher).toHaveBeenCalledTimes(2);

    // Re-verifying token1 after refresh MUST reuse preserved CryptoKey without re-importing key1
    importSpy.mockClear();
    const r3Key1Again = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, { headers: { 'Cf-Access-Jwt-Assertion': token1 } }),
      cfg,
      fetcher,
      { nowSec },
    );
    expect(r3Key1Again.valid).toBe(true);
    expect(importSpy).not.toHaveBeenCalled();
    importSpy.mockRestore();

    // C4: Unknown kid within the 30s cooldown MUST NOT trigger an outbound JWKS refresh flood
    const unknownKey = await generateTestRsaKeyPair('kid_nonexistent');
    const tokenUnknown = await signRs256Jwt(unknownKey, {
      iss: `https://${TEAM_DOMAIN}`,
      aud: AUD,
      sub: 'sub_1',
      email: 'ops@example.com',
      exp: nowSec + 300,
    });
    const r4 = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, {
        headers: { 'Cf-Access-Jwt-Assertion': tokenUnknown },
      }),
      cfg,
      fetcher,
      { nowSec: nowSec + 5 },
    );
    expect(r4.valid).toBe(false);
    expect(fetcher).toHaveBeenCalledTimes(2);

    // After the 30s cooldown elapses, a single forced refresh is permitted again
    const r5 = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, {
        headers: { 'Cf-Access-Jwt-Assertion': tokenUnknown },
      }),
      cfg,
      fetcher,
      { nowSec: nowSec + 31 },
    );
    expect(r5.valid).toBe(false);
    expect(fetcher).toHaveBeenCalledTimes(3);

    // Repeated unknown kid spam immediately after stays throttled
    const r6 = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, {
        headers: { 'Cf-Access-Jwt-Assertion': tokenUnknown },
      }),
      cfg,
      fetcher,
      { nowSec: nowSec + 35 },
    );
    expect(r6.valid).toBe(false);
    expect(fetcher).toHaveBeenCalledTimes(3);
  });

  it('safely skips non-object entries in JWKS keys array (I8c)', async () => {
    const key1 = await generateTestRsaKeyPair('kid_valid_i8c');
    const nowSec = Math.floor(Date.now() / 1000);
    const token = await signRs256Jwt(key1, {
      iss: `https://${TEAM_DOMAIN}`,
      aud: AUD,
      sub: 'sub_i8c',
      email: 'ops@example.com',
      exp: nowSec + 300,
    });

    const dirtyFetcher = vi.fn<CfAccessJwksFetcher>(async () => ({
      keys: [null, undefined, 123, 'bad', [], key1.publicJwk] as unknown as CfAccessJwksDocument['keys'],
    }));

    const res = await verifyCfAccessJwt(
      new Request(`${ORIGIN}/api/v1/auth/me`, { headers: { 'Cf-Access-Jwt-Assertion': token } }),
      {
        mode: 'sso_bypass',
        teamDomain: TEAM_DOMAIN,
        aud: AUD,
        allowedEmails: ['ops@example.com'],
      },
      dirtyFetcher,
      { nowSec },
    );
    expect(res.valid).toBe(true);
    expect(res.email).toBe('ops@example.com');
  });

  it('rejects SSRF-blocked or malformed teamDomain values without fetching JWKS', async () => {
    const key1 = await generateTestRsaKeyPair('kid_ssrf');
    const nowSec = Math.floor(Date.now() / 1000);
    const token = await signRs256Jwt(key1, {
      iss: 'https://127.0.0.1',
      aud: AUD,
      sub: 'sub_1',
      email: 'ops@example.com',
      exp: nowSec + 300,
    });
    const fetcher = vi.fn<CfAccessJwksFetcher>(async () => ({ keys: [key1.publicJwk] }));

    const badDomains = [
      '127.0.0.1',
      '169.254.169.254',
      '10.0.0.1',
      'localhost',
      'internal.local',
      '[::1]',
      'http://team.cloudflareaccess.com',
      'team.cloudflareaccess.com/evil',
      'user@team.cloudflareaccess.com',
      'team.cloudflareaccess.com:8443',
      '',
    ];

    for (const badDomain of badDomains) {
      const res = await verifyCfAccessJwt(
        new Request(`${ORIGIN}/api/v1/auth/me`, { headers: { 'Cf-Access-Jwt-Assertion': token } }),
        { mode: 'dual_layer', teamDomain: badDomain, aud: AUD },
        fetcher,
      );
      expect(res.valid, `Expected teamDomain "${badDomain}" to be rejected`).toBe(false);
    }
    expect(fetcher).not.toHaveBeenCalled();
  });

  it('wires default verifyCfAccessJwt into createApiApp() for live sso_bypass and dual_layer modes', async () => {
    await resetTables();
    const db = createDb(env.DB);
    const key1 = await generateTestRsaKeyPair('kid_live_app');
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);

    await db.insert(appSettings).values({
      key: 'cf_access',
      valueJson: JSON.stringify({
        mode: 'sso_bypass',
        teamDomain: TEAM_DOMAIN,
        aud: AUD,
        allowedEmails: ['ops@example.com'],
      }),
      updatedAt: nowMs,
    });

    const allowedJwt = await signRs256Jwt(key1, {
      iss: `https://${TEAM_DOMAIN}`,
      aud: [AUD],
      sub: 'cf_user_ops',
      email: 'ops@example.com',
      exp: nowSec + 300,
    });
    const forbiddenJwt = await signRs256Jwt(key1, {
      iss: `https://${TEAM_DOMAIN}`,
      aud: [AUD],
      sub: 'cf_user_guest',
      email: 'guest@example.com',
      exp: nowSec + 300,
    });

    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL): Promise<Response> => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === `https://${TEAM_DOMAIN}/cdn-cgi/access/certs`) {
        return new Response(JSON.stringify({ keys: [key1.publicJwk] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      throw new Error(`Unexpected fetch URL in CF Access test: ${url}`);
    }) as typeof fetch;

    try {
      // Default createApiApp() uses real verifyCfAccessJwt without passing an override!
      const app = createApiApp();

      // 1. Spoofed plain header without JWT -> 401
      const spoofRes = await app.fetch(
        new Request(`${ORIGIN}/api/v1/auth/me`, {
          headers: { 'Cf-Access-Authenticated-User-Email': 'ops@example.com' },
        }),
        env,
      );
      expect(spoofRes.status).toBe(401);

      // 2. Valid RS256 JWT with non-allowlisted email -> 403 CF_ACCESS_FORBIDDEN
      const forbiddenRes = await app.fetch(
        new Request(`${ORIGIN}/api/v1/auth/me`, {
          headers: { 'Cf-Access-Jwt-Assertion': forbiddenJwt },
        }),
        env,
      );
      expect(forbiddenRes.status).toBe(403);
      const forbiddenBody = (await forbiddenRes.json()) as { error?: { code: string } };
      expect(forbiddenBody.error?.code).toBe('CF_ACCESS_FORBIDDEN');

      // 3. Valid RS256 JWT with allowlisted email in sso_bypass -> 200 without session cookie
      const ssoOkRes = await app.fetch(
        new Request(`${ORIGIN}/api/v1/auth/me`, {
          headers: { 'Cf-Access-Jwt-Assertion': allowedJwt },
        }),
        env,
      );
      expect(ssoOkRes.status).toBe(200);
      const ssoOkBody = (await ssoOkRes.json()) as {
        ok: boolean;
        data?: { actor: string; method: string; email?: string };
      };
      expect(ssoOkBody.ok).toBe(true);
      expect(ssoOkBody.data?.actor).toBe('ops@example.com');
      expect(ssoOkBody.data?.method).toBe('cf_access_sso');

      // 4. Switch to dual_layer: valid JWT without session cookie -> 401
      await db
        .update(appSettings)
        .set({
          valueJson: JSON.stringify({
            mode: 'dual_layer',
            teamDomain: TEAM_DOMAIN,
            aud: AUD,
            allowedEmails: ['ops@example.com'],
          }),
          updatedAt: nowMs + 1,
        })
        .where(eq(appSettings.key, 'cf_access'));

      const dualNoCookieRes = await app.fetch(
        new Request(`${ORIGIN}/api/v1/auth/me`, {
          headers: { 'Cf-Access-Jwt-Assertion': allowedJwt },
        }),
        env,
      );
      expect(dualNoCookieRes.status).toBe(401);

      // Seed valid local admin session -> dual_layer with BOTH valid JWT + session cookie -> 200
      const rawSessionToken = 'live_dual_layer_session_token_abc123';
      const tokenHash = await sha256Hex(rawSessionToken);
      await db.insert(adminSessions).values({
        id: 'sess_dual_1',
        tokenHash,
        createdAt: nowMs,
        expiresAt: nowMs + 3_600_000,
        lastSeenAt: nowMs,
      });

      const dualOkRes = await app.fetch(
        new Request(`${ORIGIN}/api/v1/auth/me`, {
          headers: {
            'Cf-Access-Jwt-Assertion': allowedJwt,
            Cookie: `nc_session=${rawSessionToken}`,
          },
        }),
        env,
      );
      expect(dualOkRes.status).toBe(200);
      const dualOkBody = (await dualOkRes.json()) as {
        ok: boolean;
        data?: { actor: string; method: string; email?: string };
      };
      expect(dualOkBody.ok).toBe(true);
      expect(dualOkBody.data?.actor).toBe('ops@example.com');
      expect(dualOkBody.data?.method).toBe('cf_access_dual');

      // 4b. C4: In dual_layer mode, POST /api/v1/auth/login MUST require a valid CF Access JWT BEFORE running PBKDF2 login
      const loginNoJwtRes = await app.fetch(
        new Request(`${ORIGIN}/api/v1/auth/login`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-NC-CSRF': '1',
            Origin: ORIGIN,
          },
          body: JSON.stringify({ password: env.INIT_ADMIN_PASSWORD }),
        }),
        env,
      );
      expect(loginNoJwtRes.status).toBe(401);

      const loginForbiddenJwtRes = await app.fetch(
        new Request(`${ORIGIN}/api/v1/auth/login`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-NC-CSRF': '1',
            Origin: ORIGIN,
            'Cf-Access-Jwt-Assertion': forbiddenJwt,
          },
          body: JSON.stringify({ password: env.INIT_ADMIN_PASSWORD }),
        }),
        env,
      );
      expect(loginForbiddenJwtRes.status).toBe(403);

      const loginWithValidJwtRes = await app.fetch(
        new Request(`${ORIGIN}/api/v1/auth/login`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-NC-CSRF': '1',
            Origin: ORIGIN,
            'Cf-Access-Jwt-Assertion': allowedJwt,
          },
          body: JSON.stringify({ password: env.INIT_ADMIN_PASSWORD }),
        }),
        env,
      );
      expect(loginWithValidJwtRes.status).toBe(200);
      expect(loginWithValidJwtRes.headers.get('set-cookie')).toContain('nc_session=');

      // 5. Explicit null verifier fails closed with 503 CF_ACCESS_UNAVAILABLE
      const disabledApp = createApiApp({ verifyCfAccessJwt: null });
      const disabledRes = await disabledApp.fetch(
        new Request(`${ORIGIN}/api/v1/auth/me`, {
          headers: {
            'Cf-Access-Jwt-Assertion': allowedJwt,
            Cookie: `nc_session=${rawSessionToken}`,
          },
        }),
        env,
      );
      expect(disabledRes.status).toBe(503);
      const disabledBody = (await disabledRes.json()) as { error?: { code: string } };
      expect(disabledBody.error?.code).toBe('CF_ACCESS_UNAVAILABLE');
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});

// ---------------------------------------------------------------------------
// 3. TCPTest Adapter & Registry Integration
// ---------------------------------------------------------------------------

describe('TcpTestAdapter & provider registry integration', () => {
  const SECRET_KEY = 'tcpt_super_secret_api_key_987654321';

  it('stores apiKey privately (non-enumerable / non-serializable) and supports listProbes + getQuota with redaction', async () => {
    const seenUrls: string[] = [];
    const seenAuthHeaders: Array<string | null> = [];

    const adapter = new TcpTestAdapter({
      apiKey: SECRET_KEY,
      fetchImpl: async (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        seenUrls.push(url);
        seenAuthHeaders.push(new Headers(init?.headers).get('Authorization'));

        if (url.endsWith('/nodes')) {
          return new Response(
            JSON.stringify({
              code: 0,
              msg: 'ok',
              data: [
                {
                  node_id: 'tcpt-sh-ct',
                  name: '上海电信',
                  country: 'CN',
                  region: 'Shanghai',
                  city: 'Shanghai',
                  isp: 'China Telecom',
                  asn: 4134,
                  supports_ipv6: false,
                  online: true,
                },
                {
                  node_id: 'tcpt-bj-cu',
                  name: '北京联通',
                  country: 'CN',
                  city: 'Beijing',
                  isp: 'China Unicom',
                  asn: 4837,
                  online: true,
                },
                {
                  node_id: 'tcpt-hk-ov',
                  name: '香港 BGP',
                  country: 'HK',
                  city: 'Hong Kong',
                  isp: 'Cloudflare',
                  supports_ipv6: true,
                  online: true,
                },
              ],
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }

        if (url.endsWith('/quota')) {
          return new Response(
            JSON.stringify({
              code: 0,
              data: {
                remaining_credits: 420,
                total_credits: 1000,
                echo_secret: `Bearer ${SECRET_KEY}`,
              },
            }),
            {
              status: 200,
              headers: {
                'content-type': 'application/json',
                'X-RateLimit-Limit': '60',
                'X-RateLimit-Remaining': '58',
              },
            },
          );
        }

        throw new Error(`Unexpected URL: ${url}`);
      },
    });

    // ES #private field ensures apiKey is never exposed via reflection or serialization
    expect(JSON.stringify(adapter)).not.toContain(SECRET_KEY);
    expect(Object.keys(adapter)).not.toContain('apiKey');
    expect(Object.getOwnPropertyNames(adapter)).not.toContain('apiKey');

    const probes = await adapter.listProbes({ nowMs: 1_700_000_000_000 });
    expect(probes).toHaveLength(3);
    expect(probes[0]).toMatchObject({
      probeCode: 'tcpt-sh-ct',
      probeGroup: 'cn_ct',
      online: true,
    });
    expect(probes[1]).toMatchObject({
      probeCode: 'tcpt-bj-cu',
      probeGroup: 'cn_cu',
    });
    expect(probes[2]).toMatchObject({
      probeCode: 'tcpt-hk-ov',
      probeGroup: 'overseas',
      supportsIpv6: true,
    });

    const quota = await adapter.getQuota({ nowMs: 1_700_000_000_000 });
    expect(quota).not.toBeNull();
    expect(quota).toMatchObject({
      billingModel: 'per_probe_credit',
      remainingCredits: 420,
      totalCredits: 1000,
      rateLimitLimit: 60,
      rateLimitRemaining: 58,
      authenticated: true,
    });
    expect(JSON.stringify(quota)).not.toContain(SECRET_KEY);

    expect(seenUrls).toEqual([
      'https://tcptest.cn/api/open/v1/nodes',
      'https://tcptest.cn/api/open/v1/quota',
    ]);
    expect(seenAuthHeaders).toEqual([`Bearer ${SECRET_KEY}`, `Bearer ${SECRET_KEY}`]);
  });

  it('submits async checks, throws SUBMIT_TIMEOUT_UNCERTAIN on timeout/network failure, maps 401/402/429/5xx errors, scrubs secrets, and blocks SSRF baseUrl', async () => {
    const baseReq = {
      idempotencyKey: 'idem_tcpt_1',
      checkType: 'tcping' as const,
      targetHost: 'edge.example.com',
      targetPort: 443,
      probeSelection: { groups: ['cn_ct' as const, 'cn_cu' as const], limitPerGroup: 1 },
      timeoutMs: 3000,
    };

    // 1. Successful async submit (tcping, icmp_ping, dns) + tls_sni rejection
    const capturedBodies: Record<string, unknown>[] = [];
    const okAdapter = new TcpTestAdapter({
      apiKey: SECRET_KEY,
      fetchImpl: async (_url, init) => {
        capturedBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
        return new Response(
          JSON.stringify({
            code: 0,
            data: { task_id: `tcpt_task_${1000 + capturedBodies.length}`, estimated_credits: 2 },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      },
    });
    const submitRes = await okAdapter.submitCheck({ nowMs: 1_700_000_000_000 }, baseReq);
    expect(submitRes).toEqual({
      mode: 'async',
      externalTaskId: 'tcpt_task_1001',
      estimatedCredits: 2,
    });
    expect(capturedBodies[0]).toMatchObject({
      type: 'tcping',
      target: 'edge.example.com',
      port: 443,
    });

    const icmpRes = await okAdapter.submitCheck(
      {},
      { ...baseReq, checkType: 'icmp_ping', targetPort: undefined },
    );
    expect(icmpRes.externalTaskId).toBe('tcpt_task_1002');
    expect(capturedBodies[1]).toMatchObject({ type: 'ping', target: 'edge.example.com' });

    const dnsRes = await okAdapter.submitCheck(
      {},
      { ...baseReq, checkType: 'dns', targetPort: undefined },
    );
    expect(dnsRes.externalTaskId).toBe('tcpt_task_1003');
    expect(capturedBodies[2]).toMatchObject({ type: 'dns', target: 'edge.example.com' });

    await expect(
      okAdapter.submitCheck({}, { ...baseReq, checkType: 'tls_sni', targetSni: 'other.example.com' }),
    ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE' });

    // 2. Network error during submit -> MUST throw SUBMIT_TIMEOUT_UNCERTAIN (never blind-retry paid tasks!)
    const netErrAdapter = new TcpTestAdapter({
      apiKey: SECRET_KEY,
      fetchImpl: async () => {
        throw new Error(`Socket reset while sending ${SECRET_KEY}`);
      },
    });
    try {
      await netErrAdapter.submitCheck({}, baseReq);
      expect.unreachable('Expected SUBMIT_TIMEOUT_UNCERTAIN');
    } catch (err) {
      expect(err).toBeInstanceOf(ProviderError);
      const pe = err as ProviderError;
      expect(pe.code).toBe('SUBMIT_TIMEOUT_UNCERTAIN');
      expect(pe.message).not.toContain(SECRET_KEY);
    }

    // 3. Timeout during submit -> MUST throw SUBMIT_TIMEOUT_UNCERTAIN
    const timeoutAdapter = new TcpTestAdapter({
      apiKey: SECRET_KEY,
      fetchImpl: (_url, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            const abortErr = new Error('aborted');
            abortErr.name = 'AbortError';
            reject(abortErr);
          });
        }),
    });
    await expect(
      timeoutAdapter.submitCheck({}, { ...baseReq, timeoutMs: 40 }),
    ).rejects.toMatchObject({ code: 'SUBMIT_TIMEOUT_UNCERTAIN' });

    // 4. HTTP 401 & 403 -> PROVIDER_OUTAGE with httpStatus 401/403 and scrubbed secret
    for (const authStatus of [401, 403]) {
      const authFailAdapter = new TcpTestAdapter({
        apiKey: SECRET_KEY,
        fetchImpl: async () =>
          new Response(JSON.stringify({ code: authStatus, msg: `Invalid key ${SECRET_KEY}` }), {
            status: authStatus,
            headers: { 'content-type': 'application/json' },
          }),
      });
      try {
        await authFailAdapter.submitCheck({}, baseReq);
        expect.unreachable(`Expected ${authStatus} ProviderError`);
      } catch (err) {
        expect(err).toBeInstanceOf(ProviderError);
        const pe = err as ProviderError;
        expect(pe.code).toBe('PROVIDER_OUTAGE');
        expect(pe.httpStatus).toBe(authStatus);
        expect(pe.message).not.toContain(SECRET_KEY);
      }
    }

    // 5. HTTP 402 / insufficient balance -> PROVIDER_QUOTA_EXHAUSTED
    const quotaFailAdapter = new TcpTestAdapter({
      apiKey: SECRET_KEY,
      fetchImpl: async () =>
        new Response(JSON.stringify({ code: 402, msg: 'Insufficient balance' }), {
          status: 402,
          headers: { 'content-type': 'application/json' },
        }),
    });
    await expect(quotaFailAdapter.submitCheck({}, baseReq)).rejects.toMatchObject({
      code: 'PROVIDER_QUOTA_EXHAUSTED',
      httpStatus: 402,
    });

    // 6. HTTP 429 -> PROVIDER_RATE_LIMITED with retryAfterSec
    const rateLimitAdapter = new TcpTestAdapter({
      apiKey: SECRET_KEY,
      fetchImpl: async () =>
        new Response(JSON.stringify({ code: 429, msg: 'Too Many Requests' }), {
          status: 429,
          headers: { 'content-type': 'application/json', 'Retry-After': '45' },
        }),
    });
    await expect(rateLimitAdapter.submitCheck({}, baseReq)).rejects.toMatchObject({
      code: 'PROVIDER_RATE_LIMITED',
      httpStatus: 429,
      retryAfterSec: 45,
    });

    // 7. HTTP 503 -> PROVIDER_OUTAGE
    const outageAdapter = new TcpTestAdapter({
      apiKey: SECRET_KEY,
      fetchImpl: async () => new Response('Service Unavailable', { status: 503 }),
    });
    await expect(outageAdapter.submitCheck({}, baseReq)).rejects.toMatchObject({
      code: 'PROVIDER_OUTAGE',
      httpStatus: 503,
    });

    // 8. SSRF-blocked custom baseUrl rejected before fetch
    const ssrfFetch = vi.fn(async () => new Response('{}', { status: 200 }));
    const ssrfAdapter = new TcpTestAdapter({
      apiKey: SECRET_KEY,
      baseUrl: 'http://127.0.0.1:8080/api/open/v1',
      fetchImpl: ssrfFetch,
    });
    await expect(ssrfAdapter.submitCheck({}, baseReq)).rejects.toMatchObject({
      code: 'PROVIDER_OUTAGE',
    });
    expect(ssrfFetch).not.toHaveBeenCalled();
  });

  it('normalizes pollResult pending, completed (including target failure as observation), and expired responses', async () => {
    let pollStep = 0;
    const adapter = new TcpTestAdapter({
      apiKey: SECRET_KEY,
      fetchImpl: async () => {
        pollStep += 1;
        if (pollStep === 1) {
          return new Response(
            JSON.stringify({
              code: 0,
              data: { task_id: 'tcpt_task_1001', status: 'running', retry_after: 12, results: [] },
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
        if (pollStep === 2) {
          return new Response(
            JSON.stringify({
              code: 0,
              data: {
                task_id: 'tcpt_task_1001',
                status: 'completed',
                actual_credits: 3,
                results: [
                  {
                    node_id: 'tcpt-sh-ct',
                    name: '上海电信',
                    country: 'CN',
                    isp: 'China Telecom',
                    success: true,
                    connected_ip: '203.0.113.10',
                    rtt_min_ms: 18.2,
                    rtt_avg_ms: 21.5,
                    rtt_max_ms: 25.1,
                    loss_pct: 0,
                  },
                  {
                    node_id: 'tcpt-bj-cu',
                    name: '北京联通',
                    country: 'CN',
                    isp: 'China Unicom',
                    success: false,
                    error_detail: 'Connection timed out after 3000ms',
                  },
                  {
                    node_id: 'tcpt-hk-v6',
                    name: '香港 IPv6',
                    country: 'HK',
                    isp: 'PCCW',
                    success: false,
                    connected_ip: '2001:db8::42',
                    error_detail: 'Connection refused',
                  },
                ],
              },
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
        return new Response(JSON.stringify({ code: 404, msg: 'Task expired' }), { status: 404 });
      },
    });

    const pending = await adapter.pollResult({ nowMs: 1_700_000_010_000 }, 'tcpt_task_1001');
    expect(pending).toEqual({
      status: 'in_progress',
      observations: [],
      retryAfterSec: 12,
    });

    const completed = await adapter.pollResult({ nowMs: 1_700_000_025_000 }, 'tcpt_task_1001');
    expect(completed.status).toBe('completed');
    expect(completed.actualCredits).toBe(3);
    expect(completed.observations).toHaveLength(3);

    for (const obs of completed.observations) {
      expect(NormalizedObservationSchema.safeParse(obs).success).toBe(true);
    }

    expect(completed.observations[0]).toMatchObject({
      probeCode: 'tcpt-sh-ct',
      probeGroup: 'cn_ct',
      resolvedIp: '203.0.113.10',
      connectedIpKnown: true,
      ipVersion: 4,
      success: true,
      rttAvgMs: 21.5,
      errorClass: 'none',
    });

    // Target failures normalized as failed observations rather than throwing ProviderError
    expect(completed.observations[1]).toMatchObject({
      probeCode: 'tcpt-bj-cu',
      probeGroup: 'cn_cu',
      success: false,
      lossPct: 100,
      errorClass: 'timeout',
    });

    expect(completed.observations[2]).toMatchObject({
      probeCode: 'tcpt-hk-v6',
      probeGroup: 'overseas',
      resolvedIp: '2001:db8::42',
      connectedIpKnown: true,
      ipVersion: 6,
      success: false,
      lossPct: 100,
      errorClass: 'target_unreachable',
    });

    const expired = await adapter.pollResult({ nowMs: 1_700_005_000_000 }, 'tcpt_task_1001');
    expect(expired).toEqual({ status: 'expired', observations: [] });

    // When supportsCustomSniTls is enabled, validates targetPort (1-65535) and extracts tlsCertSubject
    const tlsAdapter = new TcpTestAdapter({
      apiKey: SECRET_KEY,
      supportsCustomSniTls: true,
      fetchImpl: async (input) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url.endsWith('/tasks')) {
          return new Response(
            JSON.stringify({ code: 0, data: { task_id: 'tcpt_tls_1', estimated_credits: 1 } }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
        return new Response(
          JSON.stringify({
            code: 0,
            data: {
              task_id: 'tcpt_tls_1',
              status: 'completed',
              results: [
                {
                  node_id: 'tcpt-sh-ct',
                  country: 'CN',
                  isp: 'China Telecom',
                  success: true,
                  connected_ip: '203.0.113.20',
                  rtt_avg_ms: 28.4,
                  ssl: { subject: 'CN=sni.example.com' },
                },
              ],
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      },
    });
    await expect(
      tlsAdapter.submitCheck(
        {},
        {
          idempotencyKey: 'idem_tls_bad_port',
          checkType: 'tls_sni',
          targetHost: '203.0.113.20',
          targetPort: 70000,
          targetSni: 'sni.example.com',
          probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
          timeoutMs: 3000,
        },
      ),
    ).rejects.toMatchObject({ code: 'PROBE_UNAVAILABLE' });

    const tlsSub = await tlsAdapter.submitCheck(
      {},
      {
        idempotencyKey: 'idem_tls_ok',
        checkType: 'tls_sni',
        targetHost: '203.0.113.20',
        targetPort: 443,
        targetSni: 'sni.example.com',
        probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
        timeoutMs: 3000,
      },
    );
    expect(tlsSub.externalTaskId).toBe('tcpt_tls_1');
    const tlsPoll = await tlsAdapter.pollResult({ nowMs: 1_700_000_030_000 }, 'tcpt_tls_1');
    expect(tlsPoll.status).toBe('completed');
    expect(tlsPoll.observations[0]).toMatchObject({
      success: true,
      tlsCertSubject: 'CN=sni.example.com',
    });
  });

  it('resolves tcptest via getProviderAdapter registry with encrypted credentials from D1', async () => {
    await resetTables();
    const db = createDb(env.DB);
    const accountId = `prov_tcpt_${crypto.randomUUID()}`;
    const encrypted = await encryptSecret(
      env.APP_MASTER_KEY,
      JSON.stringify({ apiKey: SECRET_KEY }),
      providerAccountCredentialsAad(accountId),
    );
    const nowMs = Date.now();
    await db.insert(providerAccounts).values({
      id: accountId,
      providerType: 'tcptest',
      name: 'TCPTest Main',
      enabled: 1,
      priority: 50,
      credentialsEncrypted: encrypted,
      configJson: JSON.stringify({ baseUrl: 'https://tcptest.custom.example/api/open/v1' }),
      capabilitiesJson: JSON.stringify({}),
      createdAt: nowMs,
      updatedAt: nowMs,
    });

    const row = await db
      .select()
      .from(providerAccounts)
      .where(eq(providerAccounts.id, accountId))
      .get();

    let seenUrl = '';
    let seenAuth: string | null = null;
    const adapter = await getProviderAdapter(row!, {
      masterKey: env.APP_MASTER_KEY,
      fetchImpl: async (input, init) => {
        seenUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        seenAuth = new Headers(init?.headers).get('Authorization');
        return new Response(JSON.stringify({ code: 0, data: [] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
    });

    expect(adapter.type).toBe('tcptest');
    expect(adapter.getCapabilities().billingModel).toBe('per_probe_credit');
    await adapter.listProbes({});
    expect(seenUrl).toBe('https://tcptest.custom.example/api/open/v1/nodes');
    expect(seenAuth).toBe(`Bearer ${SECRET_KEY}`);
  });
});

// ---------------------------------------------------------------------------
// 4. Apprise Notification Channel
// ---------------------------------------------------------------------------

describe('Apprise notification channel', () => {
  const sampleMsg: NotificationMessage = {
    title: '[NodeCheck] HK-Edge-01 异常',
    content: '节点 HK-Edge-01 疑似跨境受限（CN 成功率 0%，海外 100%）',
    alertType: 'node_result',
    severity: 'critical',
  };

  it('dispatches Apprise JSON POST payload with urls, tag, severity-derived type, format, and custom authHeader', async () => {
    let seenUrl = '';
    let seenMethod = '';
    let seenHeaders: Headers | null = null;
    let seenPayload: Record<string, unknown> | null = null;

    const res = await sendNotificationToChannel(
      {
        id: 'ch_apprise_1',
        channelType: 'apprise',
        config: {
          url: 'https://apprise.example.com/notify',
          urls: 'tgram://123456:BOT_SECRET_TOKEN/987654321\ndiscord://111/DISCORD_SECRET_TOKEN',
          tag: 'ops-alerts',
          format: 'markdown',
          authHeader: 'Bearer apprise_bearer_secret_xyz',
        },
      },
      sampleMsg,
      {
        fetchImpl: async (input, init) => {
          seenUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
          seenMethod = init?.method ?? 'GET';
          seenHeaders = new Headers(init?.headers);
          seenPayload = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return new Response(JSON.stringify({ error: null }), { status: 200 });
        },
      },
    );

    expect(res).toMatchObject({
      ok: true,
      channelId: 'ch_apprise_1',
      channelType: 'apprise',
      httpStatus: 200,
      chunksSent: 1,
    });
    expect(seenUrl).toBe('https://apprise.example.com/notify');
    expect(seenMethod).toBe('POST');
    expect(seenHeaders!.get('authorization')).toBe('Bearer apprise_bearer_secret_xyz');
    expect(seenHeaders!.get('content-type')).toContain('application/json');
    expect(seenPayload).toEqual({
      title: sampleMsg.title,
      body: sampleMsg.content,
      type: 'failure',
      format: 'markdown',
      urls: [
        'tgram://123456:BOT_SECRET_TOKEN/987654321',
        'discord://111/DISCORD_SECRET_TOKEN',
      ],
      tag: 'ops-alerts',
    });

    // Also supports baseUrl / appriseUrl aliases and recovery -> success default type
    let recoveryPayload: Record<string, unknown> | null = null;
    const recoveryRes = await sendNotificationToChannel(
      {
        id: 'ch_apprise_2',
        channelType: 'apprise',
        config: {
          baseUrl: 'https://apprise.example.com/notify/my_profile_key',
        },
      },
      {
        title: '[NodeCheck] HK-Edge-01 已恢复',
        content: '节点恢复正常',
        alertType: 'recovery',
        severity: 'info',
      },
      {
        fetchImpl: async (_input, init) => {
          recoveryPayload = JSON.parse(String(init?.body)) as Record<string, unknown>;
          return new Response('', { status: 200 });
        },
      },
    );
    expect(recoveryRes.ok).toBe(true);
    expect(recoveryPayload).toMatchObject({
      type: 'success',
      format: 'text',
    });
  });

  it('blocks SSRF private/metadata Apprise URLs and redirects without leaking outbound requests', async () => {
    const fetchSpy = vi.fn(async () => new Response('ok', { status: 200 }));
    const privateRes = await sendNotificationToChannel(
      {
        id: 'ch_apprise_ssrf',
        channelType: 'apprise',
        config: { appriseUrl: 'http://127.0.0.1:8000/notify' },
      },
      sampleMsg,
      { fetchImpl: fetchSpy },
    );
    expect(privateRes.ok).toBe(false);
    expect(privateRes.errorCode).toBe('SSRF_BLOCKED');
    expect(fetchSpy).not.toHaveBeenCalled();

    const redirectRes = await sendNotificationToChannel(
      {
        id: 'ch_apprise_redir',
        channelType: 'apprise',
        config: { url: 'https://apprise.example.com/notify' },
      },
      sampleMsg,
      {
        fetchImpl: async () =>
          new Response(null, {
            status: 302,
            headers: { location: 'http://169.254.169.254/latest/meta-data' },
          }),
      },
    );
    expect(redirectRes.ok).toBe(false);
    expect(redirectRes.errorCode).toBe('SSRF_BLOCKED');

    const missingUrlRes = await sendNotificationToChannel(
      { id: 'ch_apprise_empty', channelType: 'apprise', config: {} },
      sampleMsg,
      { fetchImpl: fetchSpy },
    );
    expect(missingUrlRes.ok).toBe(false);
    expect(missingUrlRes.errorCode).toBe('INVALID_CONFIG');
  });

  it('scrubs tgram:// credentials, query-string secrets, endpoint path tokens, and authHeader secrets from Apprise HTTP errors (I8f)', async () => {
    const pathSecret = 'apprise_secret_profile_token_999';
    const tgToken = '777888999:AA_APPRISE_SUPER_SECRET_BOT';
    const querySecret = 'apprise_query_secret_value_888';
    const authSecret = 'apprise_header_secret_xyz123';

    const res = await sendNotificationToChannel(
      {
        id: 'ch_apprise_err',
        channelType: 'apprise',
        config: {
          baseUrl: `https://apprise.example.com/notify/${pathSecret}`,
          urls: [
            `tgram://${tgToken}/12345678`,
            `json://hooks.example.com/alert?token=${querySecret}&mode=fast`,
          ],
          authHeader: `Bearer ${authSecret}`,
        },
      },
      sampleMsg,
      {
        fetchImpl: async () =>
          new Response(
            `Upstream failure at https://apprise.example.com/notify/${pathSecret} for tgram://${tgToken}/12345678 querySecret=${querySecret} (auth: Bearer ${authSecret})`,
            { status: 500 },
          ),
      },
    );

    expect(res.ok).toBe(false);
    expect(res.httpStatus).toBe(500);
    expect(res.errorCode).toBe('HTTP_500');
    expect(res.errorMessage).toBeDefined();
    expect(res.errorMessage).not.toContain(pathSecret);
    expect(res.errorMessage).not.toContain(tgToken);
    expect(res.errorMessage).not.toContain(querySecret);
    expect(res.errorMessage).not.toContain(authSecret);
  });
});

// ---------------------------------------------------------------------------
// 5. Optional R2 JSON Archival in Daily Maintenance
// ---------------------------------------------------------------------------

describe('Optional R2 JSON archival during daily maintenance', () => {
  beforeEach(async () => {
    await resetTables();
  });

  it('archives expiring probe_observations and node_batch_summaries to R2 BEFORE deleting them from D1, matching delete order & batchDeleteLimit', async () => {
    const db = createDb(env.DB);
    const nowMs = Date.parse('2026-12-20T03:00:00Z');
    const statDate = '2026-12-19';

    // Seed 3 expired observations (> 14 days old) + 1 fresh observation
    await db.insert(probeObservations).values([
      {
        id: 'obs_exp_1',
        batchId: 'b_old',
        taskId: 't_old',
        targetKey: 'a.example:443',
        providerAccountId: 'prov_1',
        providerType: 'tcptest',
        checkType: 'tcping',
        probeCode: 'tcpt-1',
        probeGroup: 'cn_ct',
        success: 1,
        rttAvgMs: 22.5,
        observedAt: nowMs - 20 * DAY_MS,
      },
      {
        id: 'obs_exp_2',
        batchId: 'b_old',
        taskId: 't_old',
        targetKey: 'b.example:443',
        providerAccountId: 'prov_1',
        providerType: 'tcptest',
        checkType: 'tcping',
        probeCode: 'tcpt-2',
        probeGroup: 'cn_cu',
        success: 0,
        errorClass: 'timeout',
        observedAt: nowMs - 18 * DAY_MS,
      },
      {
        id: 'obs_exp_3',
        batchId: 'b_old',
        taskId: 't_old',
        targetKey: 'c.example:443',
        providerAccountId: 'prov_1',
        providerType: 'tcptest',
        checkType: 'tcping',
        probeCode: 'tcpt-3',
        probeGroup: 'cn_cm',
        success: 1,
        rttAvgMs: 31.0,
        observedAt: nowMs - 16 * DAY_MS,
      },
      {
        id: 'obs_fresh',
        batchId: 'b_new',
        taskId: 't_new',
        targetKey: 'd.example:443',
        providerAccountId: 'prov_1',
        providerType: 'tcptest',
        checkType: 'tcping',
        probeCode: 'tcpt-1',
        probeGroup: 'cn_ct',
        success: 1,
        rttAvgMs: 19.0,
        observedAt: nowMs - 2 * DAY_MS,
      },
    ]);

    // Seed 3 expired node_batch_summaries (> 90 days old) + 1 fresh summary
    await db.insert(nodeBatchSummaries).values([
      {
        id: 'nbs_exp_1',
        batchId: 'b_old_1',
        planId: 'plan_1',
        nodeId: 'node_1',
        status: 'healthy',
        ruleVersion: 'v1.0',
        avgRttMs: 25,
        createdAt: nowMs - 100 * DAY_MS,
      },
      {
        id: 'nbs_exp_2',
        batchId: 'b_old_2',
        planId: 'plan_1',
        nodeId: 'node_1',
        status: 'partial_degraded',
        ruleVersion: 'v1.0',
        avgRttMs: 45,
        createdAt: nowMs - 95 * DAY_MS,
      },
      {
        id: 'nbs_exp_3',
        batchId: 'b_old_3',
        planId: 'plan_1',
        nodeId: 'node_1',
        status: 'healthy',
        ruleVersion: 'v1.0',
        avgRttMs: 30,
        createdAt: nowMs - 92 * DAY_MS,
      },
      {
        id: 'nbs_fresh',
        batchId: 'b_new',
        planId: 'plan_1',
        nodeId: 'node_1',
        status: 'healthy',
        ruleVersion: 'v1.0',
        avgRttMs: 20,
        createdAt: nowMs - 5 * DAY_MS,
      },
    ]);

    const { bucket, objects, putCalls } = createMockR2Bucket();
    let d1ObsCountDuringPut = -1;
    const origPut = bucket.put.bind(bucket);
    bucket.put = (async (key: string, value: unknown, options?: R2PutOptions) => {
      if (d1ObsCountDuringPut === -1) {
        // Verify D1 still has all 4 rows at the moment R2 put runs (archive happens BEFORE delete!)
        d1ObsCountDuringPut = (await db.select().from(probeObservations).all()).length;
      }
      return origPut(key, value as string, options);
    }) as R2Bucket['put'];

    const envWithR2: Cloudflare.Env = {
      ...env,
      ARCHIVE_BUCKET: bucket,
    };

    const summary = await runDailyMaintenance(envWithR2, nowMs, { batchDeleteLimit: 2 });

    expect(d1ObsCountDuringPut).toBe(4);
    expect(summary.observationsDeleted).toBe(2);
    expect(summary.summariesDeleted).toBe(2);
    expect(putCalls).toHaveLength(2);

    const obsKey = putCalls.find((k) => k.startsWith(`archive/probe_observations/${statDate}/`));
    const sumKey = putCalls.find((k) => k.startsWith(`archive/node_batch_summaries/${statDate}/`));
    expect(obsKey).toBeDefined();
    expect(sumKey).toBeDefined();
    expect(obsKey!.endsWith('.json')).toBe(true);
    expect(sumKey!.endsWith('.json')).toBe(true);

    const obsObj = objects.get(obsKey!)!;
    expect(obsObj.httpMetadata?.contentType).toBe('application/json');
    const obsPayload = JSON.parse(obsObj.body) as {
      table: string;
      statDate: string;
      rowCount: number;
      rows: Array<{ id: string }>;
    };
    expect(obsPayload.table).toBe('probe_observations');
    expect(obsPayload.statDate).toBe(statDate);
    expect(obsPayload.rowCount).toBe(2);
    expect(obsPayload.rows.map((r) => r.id)).toEqual(['obs_exp_1', 'obs_exp_2']);

    const sumObj = objects.get(sumKey!)!;
    expect(sumObj.httpMetadata?.contentType).toBe('application/json');
    const sumPayload = JSON.parse(sumObj.body) as {
      table: string;
      statDate: string;
      rowCount: number;
      rows: Array<{ id: string }>;
    };
    expect(sumPayload.table).toBe('node_batch_summaries');
    expect(sumPayload.statDate).toBe(statDate);
    expect(sumPayload.rowCount).toBe(2);
    expect(sumPayload.rows.map((r) => r.id)).toEqual(['nbs_exp_1', 'nbs_exp_2']);

    // Verify exact archived rows were deleted while excess expired + fresh rows remain in D1
    const remainingObsIds = (await db.select().from(probeObservations).all())
      .map((r) => r.id)
      .sort();
    expect(remainingObsIds).toEqual(['obs_exp_3', 'obs_fresh']);

    const remainingSumIds = (await db.select().from(nodeBatchSummaries).all())
      .map((r) => r.id)
      .sort();
    expect(remainingSumIds).toEqual(['nbs_exp_3', 'nbs_fresh']);
  });

  it('skips empty tables in R2 archival and runs cleanly when ARCHIVE_BUCKET is absent', async () => {
    const db = createDb(env.DB);
    const nowMs = Date.parse('2026-12-20T03:00:00Z');

    // Only 1 expired observation, 0 expired summaries
    await db.insert(probeObservations).values({
      id: 'obs_only_1',
      batchId: 'b_old',
      taskId: 't_old',
      targetKey: 'only.example:443',
      providerAccountId: 'prov_1',
      providerType: 'tcptest',
      checkType: 'tcping',
      probeCode: 'tcpt-1',
      probeGroup: 'cn_ct',
      success: 1,
      observedAt: nowMs - 20 * DAY_MS,
    });

    const { bucket, putCalls } = createMockR2Bucket();
    const res1 = await runDailyMaintenance({ ...env, ARCHIVE_BUCKET: bucket }, nowMs);
    expect(res1.observationsDeleted).toBe(1);
    expect(res1.summariesDeleted).toBe(0);
    // Only probe_observations object written; empty node_batch_summaries skipped!
    expect(putCalls).toHaveLength(1);
    expect(putCalls[0]).toMatch(/^archive\/probe_observations\/2026-12-19\/.+\.json$/);

    // Direct call with no expiring rows writes 0 objects
    const archiveEmpty = await archiveExpiredMaintenanceData({
      env: { ...env, ARCHIVE_BUCKET: bucket },
      db,
      nowMs,
      statDate: '2026-12-19',
      retentionDays: { observations: 14, batches: 90, daily: 365 },
      cutoffs: {
        observationsBeforeMs: nowMs - 14 * DAY_MS,
        summariesBeforeMs: nowMs - 90 * DAY_MS,
        batchesBeforeMs: nowMs - 90 * DAY_MS,
        dailyBeforeDate: '2025-12-20',
        outboxAndDlqBeforeMs: nowMs - 7 * DAY_MS,
      },
      batchDeleteLimit: 2000,
      logger: { debug() {}, info() {}, warn() {}, error() {} },
    });
    expect(archiveEmpty).toEqual({
      archived: false,
      observationsArchived: 0,
      summariesArchived: 0,
      keys: [],
    });
    expect(putCalls).toHaveLength(1);

    // When ARCHIVE_BUCKET is absent, runDailyMaintenance completes cleanly without error
    await db.insert(probeObservations).values({
      id: 'obs_no_r2',
      batchId: 'b_old',
      taskId: 't_old',
      targetKey: 'nor2.example:443',
      providerAccountId: 'prov_1',
      providerType: 'tcptest',
      checkType: 'tcping',
      probeCode: 'tcpt-1',
      probeGroup: 'cn_ct',
      success: 1,
      observedAt: nowMs - 20 * DAY_MS,
    });
    const resNoBucket = await runDailyMaintenance({ ...env, ARCHIVE_BUCKET: undefined }, nowMs);
    expect(resNoBucket.observationsDeleted).toBe(1);

    // If R2 put fails, maintenance aborts BEFORE deleting D1 rows (zero data loss)
    await db.insert(probeObservations).values({
      id: 'obs_keep_on_r2_err',
      batchId: 'b_old',
      taskId: 't_old',
      targetKey: 'keep.example:443',
      providerAccountId: 'prov_1',
      providerType: 'tcptest',
      checkType: 'tcping',
      probeCode: 'tcpt-1',
      probeGroup: 'cn_ct',
      success: 1,
      observedAt: nowMs - 20 * DAY_MS,
    });
    const failingBucket = {
      async put() {
        throw new Error('R2 temporary outage');
      },
    } as unknown as R2Bucket;
    await expect(
      runDailyMaintenance({ ...env, ARCHIVE_BUCKET: failingBucket }, nowMs),
    ).rejects.toThrow('R2 temporary outage');
    const stillPresent = await db.select().from(probeObservations).all();
    expect(stillPresent.map((r) => r.id)).toEqual(['obs_keep_on_r2_err']);
  });
});
