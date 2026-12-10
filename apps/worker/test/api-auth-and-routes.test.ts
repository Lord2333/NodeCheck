import {
  APP_VERSION,
  PollingConfigSchema,
  StagesConfigSchema,
  ThresholdsSchema,
  ZERO_COST_RECOMMENDED_PRESET,
} from '@nodecheck/shared';
import { SELF } from 'cloudflare:test';
import { env } from 'cloudflare:workers';
import { eq } from 'drizzle-orm';
import { beforeEach, describe, expect, it } from 'vitest';
import { createApiApp } from '../src/api/app';
import {
  buildLiveCostEstimateInput,
  estimateCronRunsPerDay,
  loadCfAccessSetting,
} from '../src/api/helpers';
import { createDb } from '../src/db/client';
import {
  adminSessions,
  appSettings,
  auditLogs,
  checkBatches,
  checkPlans,
  dlqMessages,
  loginRateLimits,
  nodeBatchSummaries,
  nodeCurrentStates,
  nodeDailyStats,
  nodePlanStates,
  nodes,
  notificationChannels,
  notificationLogs,
  probeObservations,
  providerAccounts,
  selfHostedAgents,
} from '../src/db/schema';
import worker from '../src/index';
import type { ProbeProviderAdapter } from '../src/providers/types';
import { handleCheckQueueBatch, type QueuePayload } from '../src/queue/consumer';
import { enqueueDnsRefreshChunks } from '../src/queue/handlers';
import { triggerManualBatch } from '../src/scheduler/tick';
import { encryptSecret, sha256Hex } from '../src/security/crypto';
import { applyInitialMigration } from './helpers/migrate';

const ORIGIN = 'https://app.example';

const ALL_TABLES_DELETE_ORDER = [
  'dlq_messages',
  'notification_logs',
  'outbox_events',
  'notification_policies',
  'notification_channels',
  'node_daily_stats',
  'node_batch_summaries',
  'node_current_states',
  'node_plan_states',
  'probe_observations',
  'check_tasks',
  'check_batches',
  'check_plans',
  'probe_catalog_cache',
  'self_hosted_agents',
  'provider_accounts',
  'subscription_nodes',
  'nodes',
  'subscriptions',
  'audit_logs',
  'login_rate_limits',
  'admin_sessions',
  'app_settings',
] as const;

async function resetDb(): Promise<void> {
  await applyInitialMigration(env.DB);
  for (const table of ALL_TABLES_DELETE_ORDER) {
    await env.DB.prepare(`DELETE FROM ${table}`).run();
  }
}

function extractSessionCookie(res: Response): { cookiePair: string; token: string; rawHeader: string } {
  const rawHeader = res.headers.get('set-cookie') ?? '';
  const match = /nc_session=([^;]+)/.exec(rawHeader);
  if (!match || !match[1]) {
    throw new Error(`Expected nc_session Set-Cookie header, got: ${rawHeader}`);
  }
  return {
    cookiePair: `nc_session=${match[1]}`,
    token: match[1],
    rawHeader,
  };
}

async function loginAsAdmin(opts?: {
  password?: string;
  ip?: string;
  origin?: string;
}): Promise<{ res: Response; cookiePair: string; token: string; rawSetCookie: string }> {
  const password = opts?.password ?? env.INIT_ADMIN_PASSWORD;
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-NC-CSRF': '1',
    Origin: opts?.origin ?? ORIGIN,
  };
  if (opts?.ip) {
    headers['CF-Connecting-IP'] = opts.ip;
  }
  const res = await SELF.fetch(`${ORIGIN}/api/v1/auth/login`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ password }),
  });
  if (res.status !== 200) {
    return { res, cookiePair: '', token: '', rawSetCookie: res.headers.get('set-cookie') ?? '' };
  }
  const parsed = extractSessionCookie(res);
  return {
    res,
    cookiePair: parsed.cookiePair,
    token: parsed.token,
    rawSetCookie: parsed.rawHeader,
  };
}

async function apiJson<T = Record<string, unknown>>(
  path: string,
  opts: {
    method?: string;
    cookie?: string;
    body?: unknown;
    csrf?: boolean;
    origin?: string;
    headers?: Record<string, string>;
  } = {},
): Promise<{ res: Response; json: { ok: boolean; data?: T; error?: { code: string; message: string; details?: unknown } }; text: string }> {
  const method = opts.method ?? 'GET';
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  if (opts.cookie) {
    headers.Cookie = opts.cookie;
  }
  if (method !== 'GET' && method !== 'HEAD') {
    if (opts.csrf !== false) {
      headers['X-NC-CSRF'] = '1';
    }
    headers.Origin = opts.origin ?? ORIGIN;
  }
  let body: string | undefined;
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }
  const res = await SELF.fetch(`${ORIGIN}${path}`, {
    method,
    headers,
    body,
  });
  const text = await res.text();
  const json = JSON.parse(text) as {
    ok: boolean;
    data?: T;
    error?: { code: string; message: string; details?: unknown };
  };
  return { res, json, text };
}

describe('Task 10: Hono + Zod REST API, session auth, rate limit, CSRF, secret masking & Worker entrypoints', () => {
  beforeEach(async () => {
    await resetDb();
  });

  describe('1. Auth, CSRF, IP sliding-window rate limit & password change revocation', () => {
    it('rejects unauthenticated requests with 401 and enforces X-NC-CSRF and Origin on non-safe methods', async () => {
      const unauth = await SELF.fetch(`${ORIGIN}/api/v1/dashboard/summary`);
      expect(unauth.status).toBe(401);
      const unauthJson = (await unauth.json()) as { ok: boolean; error?: { code: string } };
      expect(unauthJson.ok).toBe(false);
      expect(unauthJson.error?.code).toBe('UNAUTHORIZED');

      const unauthMe = await SELF.fetch(`${ORIGIN}/api/v1/auth/me`);
      expect(unauthMe.status).toBe(401);

      // Missing X-NC-CSRF on login
      const missingCsrf = await SELF.fetch(`${ORIGIN}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
        body: JSON.stringify({ password: env.INIT_ADMIN_PASSWORD }),
      });
      expect(missingCsrf.status).toBe(403);
      const missingCsrfBody = (await missingCsrf.json()) as { ok: boolean; error?: { code: string } };
      expect(missingCsrfBody.ok).toBe(false);
      expect(missingCsrfBody.error?.code).toBe('CSRF_REQUIRED');

      // Wrong Origin on login even with X-NC-CSRF: 1
      const badOrigin = await SELF.fetch(`${ORIGIN}/api/v1/auth/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-NC-CSRF': '1',
          Origin: 'https://evil.attacker',
        },
        body: JSON.stringify({ password: env.INIT_ADMIN_PASSWORD }),
      });
      expect(badOrigin.status).toBe(403);
      const badOriginBody = (await badOrigin.json()) as { ok: boolean; error?: { code: string } };
      expect(badOriginBody.ok).toBe(false);
      expect(badOriginBody.error?.code).toBe('CSRF_ORIGIN_MISMATCH');
    });

    it('locks out an IP after 5 failed logins (429 with Retry-After blocking even valid password) and clears bucket on success after expiry', async () => {
      const db = createDb(env.DB);
      const attackerIp = '203.0.113.42';

      for (let i = 0; i < 5; i++) {
        const bad = await loginAsAdmin({ password: 'wrong-password', ip: attackerIp });
        expect(bad.res.status).toBe(401);
      }

      // 6th attempt from same IP even with valid INIT_ADMIN_PASSWORD must be 429 + Retry-After
      const lockedAttempt = await loginAsAdmin({ password: env.INIT_ADMIN_PASSWORD, ip: attackerIp });
      expect(lockedAttempt.res.status).toBe(429);
      const retryAfter = Number(lockedAttempt.res.headers.get('Retry-After'));
      expect(retryAfter).toBeGreaterThan(0);
      const lockedBody = (await lockedAttempt.res.json()) as { ok: boolean; error?: { code: string } };
      expect(lockedBody.ok).toBe(false);
      expect(lockedBody.error?.code).toBe('RATE_LIMITED');

      // Different IP is unaffected
      const otherIpLogin = await loginAsAdmin({ password: env.INIT_ADMIN_PASSWORD, ip: '198.51.100.7' });
      expect(otherIpLogin.res.status).toBe(200);

      // Simulate lockout expiration -> valid login succeeds and clears bucket
      const bucketKey = `ip:${await sha256Hex(attackerIp)}`;
      await db
        .update(loginRateLimits)
        .set({ lockedUntil: Date.now() - 1000 })
        .where(eq(loginRateLimits.bucketKey, bucketKey));

      const unlocked = await loginAsAdmin({ password: env.INIT_ADMIN_PASSWORD, ip: attackerIp });
      expect(unlocked.res.status).toBe(200);

      const remainingBucket = await db
        .select()
        .from(loginRateLimits)
        .where(eq(loginRateLimits.bucketKey, bucketKey))
        .get();
      expect(remainingBucket).toBeUndefined();
    });

    it('sets HttpOnly/Secure/SameSite=Lax cookie, stores only SHA-256 token hash in D1, and revokes ALL sessions on password change', async () => {
      const db = createDb(env.DB);

      // Login session A & session B with INIT_ADMIN_PASSWORD
      const sessA = await loginAsAdmin({ ip: '198.51.100.1' });
      expect(sessA.res.status).toBe(200);
      expect(sessA.rawSetCookie).toContain('HttpOnly');
      expect(sessA.rawSetCookie).toContain('Secure');
      expect(sessA.rawSetCookie).toContain('SameSite=Lax');
      expect(sessA.rawSetCookie).toContain('Max-Age=604800');
      expect(sessA.token.length).toBeGreaterThanOrEqual(43);

      // DB stores ONLY sha256(token), never plaintext token
      const expectedHash = await sha256Hex(sessA.token);
      const sessionRows = await db.select().from(adminSessions).all();
      expect(sessionRows).toHaveLength(1);
      expect(sessionRows[0]?.tokenHash).toBe(expectedHash);
      expect(sessionRows[0]?.tokenHash).not.toBe(sessA.token);

      const sessB = await loginAsAdmin({ ip: '198.51.100.2' });
      expect(sessB.res.status).toBe(200);

      // GET /auth/me works and reports mustChangePassword: true
      const meBefore = await apiJson<{ mustChangePassword: boolean; actor: string }>(
        '/api/v1/auth/me',
        { cookie: sessA.cookiePair },
      );
      expect(meBefore.res.status).toBe(200);
      expect(meBefore.json.ok).toBe(true);
      expect(meBefore.json.data?.mustChangePassword).toBe(true);

      // Authenticated write without CSRF header must still return 403
      const noCsrfWrite = await apiJson('/api/v1/nodes', {
        method: 'POST',
        cookie: sessA.cookiePair,
        csrf: false,
        body: { host: 'example.com', port: 443 },
      });
      expect(noCsrfWrite.res.status).toBe(403);

      // Wrong current password rejected
      const badPw = await apiJson('/api/v1/auth/password', {
        method: 'POST',
        cookie: sessA.cookiePair,
        body: { currentPassword: 'wrong-password', newPassword: 'NewStrongPassword!2026' },
      });
      expect(badPw.res.status).toBe(400);

      // Valid password change updates PBKDF2-100k in app_settings('auth'), deletes ALL admin_sessions, clears cookie, writes audit log
      const newPassword = 'NewStrongPassword!2026';
      const changePw = await apiJson('/api/v1/auth/password', {
        method: 'POST',
        cookie: sessA.cookiePair,
        body: { currentPassword: env.INIT_ADMIN_PASSWORD, newPassword },
      });
      expect(changePw.res.status).toBe(200);
      expect(changePw.res.headers.get('set-cookie') ?? '').toContain('Max-Age=0');

      const authSetting = await db
        .select()
        .from(appSettings)
        .where(eq(appSettings.key, 'auth'))
        .get();
      expect(authSetting).toBeDefined();
      const parsedAuth = JSON.parse(authSetting!.valueJson) as {
        passwordHash: string;
        salt: string;
        iterations: number;
        hashVersion: string;
      };
      expect(parsedAuth.iterations).toBe(100_000);
      expect(parsedAuth.hashVersion).toBe('v1');
      expect(parsedAuth.passwordHash).toMatch(/^[0-9a-f]{64}$/);
      expect(parsedAuth.salt).toMatch(/^[0-9a-f]{32}$/);

      const remainingSessions = await db.select().from(adminSessions).all();
      expect(remainingSessions).toHaveLength(0);

      const audits = await db.select().from(auditLogs).all();
      const pwAudit = audits.find((a) => a.action === 'auth.password_changed');
      expect(pwAudit).toBeDefined();
      expect(pwAudit?.detailJson ?? '').not.toContain(newPassword);
      expect(pwAudit?.detailJson ?? '').not.toContain(parsedAuth.passwordHash);

      // BOTH old sessions must immediately return 401
      const oldA = await apiJson('/api/v1/auth/me', { cookie: sessA.cookiePair });
      expect(oldA.res.status).toBe(401);
      const oldB = await apiJson('/api/v1/auth/me', { cookie: sessB.cookiePair });
      expect(oldB.res.status).toBe(401);

      // INIT_ADMIN_PASSWORD must now be rejected (never fallback)
      const initLogin = await loginAsAdmin({ password: env.INIT_ADMIN_PASSWORD, ip: '198.51.100.3' });
      expect(initLogin.res.status).toBe(401);

      // New password succeeds and reports mustChangePassword: false
      const newLogin = await loginAsAdmin({ password: newPassword, ip: '198.51.100.4' });
      expect(newLogin.res.status).toBe(200);
      const meAfter = await apiJson<{ mustChangePassword: boolean }>('/api/v1/auth/me', {
        cookie: newLogin.cookiePair,
      });
      expect(meAfter.res.status).toBe(200);
      expect(meAfter.json.data?.mustChangePassword).toBe(false);

      // Logout revokes session
      const logoutRes = await apiJson('/api/v1/auth/logout', {
        method: 'POST',
        cookie: newLogin.cookiePair,
      });
      expect(logoutRes.res.status).toBe(200);
      expect(logoutRes.res.headers.get('set-cookie') ?? '').toContain('Max-Age=0');
      const afterLogout = await apiJson('/api/v1/auth/me', { cookie: newLogin.cookiePair });
      expect(afterLogout.res.status).toBe(401);
    });
  });

  describe('2. Secret masking across all GET routes & backup export + SSRF blocking', () => {
    it('never leaks plaintext credentials, URLs, tokens, webhook keys, or password hashes on any GET route or backup export', async () => {
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;

      const btSecret = 'bt_super_secret_apikey_9876543210';
      const agentSecret = 'agent_hmac_super_secret_abcdef12345';
      const subToken = 'sub_secret_token_xyz999888';
      const tgBotToken = '123456789:AAsuperSecretTelegramBotToken999';
      const feishuHookSecret = 'feishu_hook_secret_path_777666';
      const feishuSignSecret = 'feishu_hmac_sign_secret_555444';

      // Create bt_probe provider
      const createBt = await apiJson<{ id: string }>('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: {
          providerType: 'bt_probe',
          name: 'BT Commercial',
          credentials: { apiKey: btSecret },
          config: {},
        },
      });
      expect(createBt.res.status).toBe(201);
      expect(createBt.text).not.toContain(btSecret);

      // Create self_hosted provider + agent
      const createSh = await apiJson<{ id: string }>('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: {
          providerType: 'self_hosted',
          name: 'Self Hosted Cluster',
          config: {},
        },
      });
      expect(createSh.res.status).toBe(201);
      const shProviderId = createSh.json.data!.id;

      const createAgent = await apiJson<{ id: string; hasSecret: boolean }>(
        `/api/v1/providers/${shProviderId}/agents`,
        {
          method: 'POST',
          cookie,
          body: {
            name: 'CN Telecom Probe',
            baseUrl: 'https://probe-ct.example.com',
            secret: agentSecret,
            probeGroup: 'cn_ct',
          },
        },
      );
      expect(createAgent.res.status).toBe(201);
      expect(createAgent.json.data?.hasSecret).toBe(true);
      expect(createAgent.text).not.toContain(agentSecret);

      // Create subscription with secret query token
      const createSub = await apiJson<{ id: string; hasUrl: boolean }>('/api/v1/subscriptions', {
        method: 'POST',
        cookie,
        body: {
          name: 'Primary Sub',
          url: `https://sub.example.com/api/v1/client/subscribe?token=${subToken}`,
        },
      });
      expect(createSub.res.status).toBe(201);
      expect(createSub.json.data?.hasUrl).toBe(true);
      expect(createSub.text).not.toContain(subToken);

      // Create Telegram & Feishu notification channels
      const createTg = await apiJson<{ id: string; hasSecret: boolean }>(
        '/api/v1/notifications/channels',
        {
          method: 'POST',
          cookie,
          body: {
            name: 'Ops Telegram',
            channelType: 'telegram',
            config: { botToken: tgBotToken, chatId: '-100123456' },
          },
        },
      );
      expect(createTg.res.status).toBe(201);
      expect(createTg.json.data?.hasSecret).toBe(true);
      expect(createTg.text).not.toContain(tgBotToken);

      const createFeishu = await apiJson<{ id: string; hasSecret: boolean }>(
        '/api/v1/notifications/channels',
        {
          method: 'POST',
          cookie,
          body: {
            name: 'Ops Feishu',
            channelType: 'feishu',
            config: {
              webhookUrl: `https://open.feishu.cn/open-apis/bot/v2/hook/${feishuHookSecret}`,
              secret: feishuSignSecret,
            },
          },
        },
      );
      expect(createFeishu.res.status).toBe(201);
      expect(createFeishu.text).not.toContain(feishuHookSecret);
      expect(createFeishu.text).not.toContain(feishuSignSecret);

      // Verify ALL GET endpoints and backup export contain ZERO plaintext secrets
      const allSecrets = [
        btSecret,
        agentSecret,
        subToken,
        tgBotToken,
        feishuHookSecret,
        feishuSignSecret,
      ];

      const getEndpoints = [
        '/api/v1/providers',
        `/api/v1/providers/${shProviderId}/agents`,
        '/api/v1/subscriptions',
        '/api/v1/notifications/channels',
        '/api/v1/settings',
        '/api/v1/settings/backup/export',
      ];

      for (const ep of getEndpoints) {
        const res = await apiJson(ep, { cookie });
        expect(res.res.status, `GET ${ep} status`).toBe(200);
        expect(res.json.ok, `GET ${ep} ok`).toBe(true);
        for (const secret of allSecrets) {
          expect(res.text, `GET ${ep} leaked secret`).not.toContain(secret);
        }
      }
    });

    it('blocks SSRF targets (169.254.169.254 and 127.0.0.1) on subscriptions, agents, providers, and notification channels', async () => {
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;

      const createSh = await apiJson<{ id: string }>('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: { providerType: 'self_hosted', name: 'SH', config: {} },
      });
      const shId = createSh.json.data!.id;

      for (const ssrfUrl of ['http://169.254.169.254/latest/meta-data', 'http://127.0.0.1:8080/api']) {
        const subRes = await apiJson('/api/v1/subscriptions', {
          method: 'POST',
          cookie,
          body: { name: 'Bad Sub', url: ssrfUrl },
        });
        expect(subRes.res.status).toBe(400);
        expect(subRes.json.error?.code).toBe('SSRF_BLOCKED');

        const agentRes = await apiJson(`/api/v1/providers/${shId}/agents`, {
          method: 'POST',
          cookie,
          body: { name: 'Bad Agent', baseUrl: ssrfUrl, secret: 'abc123456', probeGroup: 'overseas' },
        });
        expect(agentRes.res.status).toBe(400);
        expect(agentRes.json.error?.code).toBe('SSRF_BLOCKED');

        const chRes = await apiJson('/api/v1/notifications/channels', {
          method: 'POST',
          cookie,
          body: { name: 'Bad Hook', channelType: 'webhook', config: { url: ssrfUrl } },
        });
        expect(chRes.res.status).toBe(400);
        expect(chRes.json.error?.code).toBe('SSRF_BLOCKED');

        const provRes = await apiJson('/api/v1/providers', {
          method: 'POST',
          cookie,
          body: { providerType: 'globalping', name: 'Bad Prov', config: { baseUrl: ssrfUrl } },
        });
        expect(provRes.res.status).toBe(400);
        expect(provRes.json.error?.code).toBe('SSRF_BLOCKED');
      }
    });
  });

  describe('3. Functional CRUD: nodes import & overrides, plans & preview-cron & run-now, batches, DLQ, cost-estimate, dashboard & queue routing', () => {
    it('imports nodes stripping credentials, records manual_override_json on PATCH, runs plans/cron/batches/DLQ/cost-estimate/dashboard', async () => {
      const db = createDb(env.DB);
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;

      // 1. Node import via rawText (verifying credential stripping)
      const vlessUuid = '11111111-2222-3333-4444-555555555555';
      const trojanPass = 'ultra-secret-trojan-password-999';
      const rawImportText = [
        `vless://${vlessUuid}@hk.node.example:443?sni=cdn.example.com#HK-Edge-1`,
        `trojan://${trojanPass}@jp.node.example:8443?sni=jp.cdn.example#JP-Edge-2`,
      ].join('\n');

      const importRes = await apiJson<{
        addedCount: number;
        strippedSecretCount: number;
      }>('/api/v1/nodes/import', {
        method: 'POST',
        cookie,
        body: { rawText: rawImportText, groupName: 'Asia', tags: ['prod'] },
      });
      expect(importRes.res.status).toBe(200);
      expect(importRes.json.data?.addedCount).toBe(2);
      expect(importRes.json.data?.strippedSecretCount).toBeGreaterThanOrEqual(2);
      expect(importRes.text).not.toContain(vlessUuid);
      expect(importRes.text).not.toContain(trojanPass);

      // Verify D1 nodes table has zero credentials
      const allNodesDb = await db.select().from(nodes).all();
      expect(allNodesDb).toHaveLength(2);
      expect(JSON.stringify(allNodesDb)).not.toContain(vlessUuid);
      expect(JSON.stringify(allNodesDb)).not.toContain(trojanPass);

      // Also test pre-parsed allowlisted endpoints array stripping unknown credential fields
      const epImport = await apiJson<{ addedCount: number }>('/api/v1/nodes/import', {
        method: 'POST',
        cookie,
        body: {
          endpoints: [
            {
              name: 'US-Manual',
              host: 'us.node.example',
              port: 443,
              sni: 'us.cdn.example',
              password: 'should-be-dropped-immediately',
              uuid: 'should-also-be-dropped',
            },
          ],
        },
      });
      expect(epImport.res.status).toBe(200);
      expect(epImport.json.data?.addedCount).toBe(1);
      expect(epImport.text).not.toContain('should-be-dropped');

      // 2. PATCH /api/v1/nodes/:id records manual_override_json
      const hkNode = allNodesDb.find((n) => n.host === 'hk.node.example')!;
      const patchNode = await apiJson<{ id: string; name: string; manualOverrides: string[] }>(
        `/api/v1/nodes/${hkNode.id}`,
        {
          method: 'PATCH',
          cookie,
          body: { name: 'HK-Renamed', groupName: 'VIP' },
        },
      );
      expect(patchNode.res.status).toBe(200);
      expect(patchNode.json.data?.name).toBe('HK-Renamed');
      expect(patchNode.json.data?.manualOverrides).toEqual(expect.arrayContaining(['name', 'groupName']));

      const updatedHkDb = await db.select().from(nodes).where(eq(nodes.id, hkNode.id)).get();
      expect(updatedHkDb?.manualOverrideJson).toBeTruthy();
      expect(JSON.parse(updatedHkDb!.manualOverrideJson!)).toEqual(
        expect.arrayContaining(['name', 'groupName']),
      );

      // 3. Create provider account (globalping) & test resume endpoint
      const createGp = await apiJson<{ id: string }>('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: { providerType: 'globalping', name: 'Globalping Free', config: {} },
      });
      expect(createGp.res.status).toBe(201);
      const gpId = createGp.json.data!.id;

      // Simulate circuit breaker open, then call POST /providers/:id/resume
      await db
        .update(providerAccounts)
        .set({
          pauseReason: 'circuit_open',
          pausedUntil: Date.now() + 600_000,
          consecutiveApiErrors: 5,
        })
        .where(eq(providerAccounts.id, gpId));

      const resumeRes = await apiJson<{ pauseReason: string | null; consecutiveApiErrors: number }>(
        `/api/v1/providers/${gpId}/resume`,
        { method: 'POST', cookie },
      );
      expect(resumeRes.res.status).toBe(200);
      expect(resumeRes.json.data?.pauseReason).toBeNull();
      expect(resumeRes.json.data?.consecutiveApiErrors).toBe(0);

      // 4. POST /api/v1/plans/preview-cron
      const previewRes = await apiJson<{ nextRuns: string[] }>('/api/v1/plans/preview-cron', {
        method: 'POST',
        cookie,
        body: { cronExpr: '0 */2 * * *', timezone: 'Asia/Shanghai', count: 5 },
      });
      expect(previewRes.res.status).toBe(200);
      expect(previewRes.json.data?.nextRuns).toHaveLength(5);

      // 5. POST /api/v1/plans + POST /api/v1/plans/:id/run-now
      const createPlan = await apiJson<{ id: string; nextRunAtUtc: number }>('/api/v1/plans', {
        method: 'POST',
        cookie,
        body: {
          name: 'Every 2h Primary',
          cronExpr: '0 */2 * * *',
          timezone: 'Asia/Shanghai',
          targetSelector: { mode: 'all' },
          checkStrategy: 'quota_saver',
          enabledCheckTypes: ['tcping'],
          stagesConfig: {
            primary: [
              {
                providerAccountId: gpId,
                checkTypes: ['tcping'],
                probeSelection: { groups: ['overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: true,
          },
        },
      });
      expect(createPlan.res.status).toBe(201);
      const planId = createPlan.json.data!.id;
      expect(createPlan.json.data!.nextRunAtUtc).toBeGreaterThan(Date.now() - 60_000);

      const nowSeed = Date.now();
      await db
        .update(nodes)
        .set({
          detectedIpProtocol: 'ipv4',
          ipProtocolSource: 'dns_a_only',
          dnsCheckedAt: nowSeed,
          dnsTtlExpiresAt: nowSeed + 86_400_000 * 365,
        })
        .where(eq(nodes.id, hkNode.id));

      const runNow = await apiJson<{ batchId: string }>(`/api/v1/plans/${planId}/run-now`, {
        method: 'POST',
        cookie,
        body: { mutateHysteresis: true, sendNotifications: false },
      });
      expect(runNow.res.status).toBe(202);
      const batchId = runNow.json.data!.batchId;
      expect(batchId).toMatch(/^batch_/);

      // Also test POST /api/v1/nodes/:id/check-now
      const nodeCheckNow = await apiJson<{ batchId: string }>(`/api/v1/nodes/${hkNode.id}/check-now`, {
        method: 'POST',
        cookie,
        body: {},
      });
      expect(nodeCheckNow.res.status).toBe(202);
      const nodeBatchRow = await db
        .select()
        .from(checkBatches)
        .where(eq(checkBatches.id, nodeCheckNow.json.data!.batchId))
        .get();
      expect(nodeBatchRow?.triggerType).toBe('manual_node');
      expect(nodeBatchRow?.mutateHysteresis).toBe(0);
      expect(nodeBatchRow?.sendNotifications).toBe(0);

      // 6. GET /api/v1/batches & GET /api/v1/batches/:id + node history
      const nowMs = Date.now();
      await db.insert(probeObservations).values([
        {
          id: 'obs_v4',
          batchId,
          taskId: 'task_fake_1',
          targetKey: hkNode.endpointKey,
          providerAccountId: gpId,
          providerType: 'globalping',
          checkType: 'tcping',
          probeCode: 'gp-hk-1',
          probeGroup: 'overseas',
          probeLabel: 'HK Globalping',
          ipVersion: 4,
          resolvedIp: '203.0.113.5',
          connectedIpKnown: 1,
          success: 1,
          rttAvgMs: 42,
          errorClass: 'none',
          observedAt: nowMs,
        },
        {
          id: 'obs_v6',
          batchId,
          taskId: 'task_fake_1',
          targetKey: hkNode.endpointKey,
          providerAccountId: gpId,
          providerType: 'globalping',
          checkType: 'tcping',
          probeCode: 'gp-jp-1',
          probeGroup: 'cn_ct',
          probeLabel: 'CT Probe',
          ipVersion: 6,
          resolvedIp: '2001:db8::1',
          connectedIpKnown: 1,
          success: 0,
          errorClass: 'timeout',
          observedAt: nowMs,
        },
      ]);
      await db.insert(nodeBatchSummaries).values({
        id: 'nbs_1',
        batchId,
        planId,
        nodeId: hkNode.id,
        status: 'gfw_blocked',
        ruleVersion: 'v1.0',
        cnTcpSuccessRate: 0,
        overseasTcpSuccessRate: 100,
        avgRttMs: 42,
        explanationText: '大陆三网 TCP 失败，海外对照正常，疑似跨境访问受限',
        createdAt: nowMs,
      });
      await db.insert(nodeDailyStats).values({
        nodeId: hkNode.id,
        statDate: new Date(nowMs).toISOString().slice(0, 10),
        totalChecks: 1,
        healthyChecks: 0,
        abnormalChecks: 1,
        indeterminateChecks: 0,
        avgRttMs: 42,
      });
      await db.insert(nodeCurrentStates).values({
        nodeId: hkNode.id,
        status: 'gfw_blocked',
        sourcePlanId: planId,
        lastBatchId: batchId,
        lastCheckedAt: nowMs,
        lastValidCheckAt: nowMs,
        lastStatusChangedAt: nowMs,
        ruleVersion: 'v1.0',
        explanationText: '大陆三网 TCP 失败，海外对照正常，疑似跨境访问受限',
      });

      const batchesList = await apiJson<{ items: Array<{ id: string }>; total: number }>(
        '/api/v1/batches',
        { cookie },
      );
      expect(batchesList.res.status).toBe(200);
      expect(batchesList.json.data!.total).toBeGreaterThanOrEqual(2);

      const batchDetail = await apiJson<{
        batch: { id: string };
        observationsByTarget: Record<string, { ipv4: unknown[]; ipv6: unknown[] }>;
        nodeSummaries: unknown[];
      }>(`/api/v1/batches/${batchId}`, { cookie });
      expect(batchDetail.res.status).toBe(200);
      expect(batchDetail.json.data?.observationsByTarget[hkNode.endpointKey]?.ipv4).toHaveLength(1);
      expect(batchDetail.json.data?.observationsByTarget[hkNode.endpointKey]?.ipv6).toHaveLength(1);
      expect(batchDetail.json.data?.nodeSummaries).toHaveLength(1);

      const historyRes = await apiJson<{ summaries: unknown[]; dailyStats: unknown[] }>(
        `/api/v1/nodes/${hkNode.id}/history`,
        { cookie },
      );
      expect(historyRes.res.status).toBe(200);
      expect(historyRes.json.data?.summaries).toHaveLength(1);
      expect(historyRes.json.data?.dailyStats).toHaveLength(1);

      // 7. DLQ: GET, replay (notify allowed, submit_chunk rejected 409), dismiss
      await db.insert(dlqMessages).values([
        {
          id: 'dlq_notify_1',
          messageType: 'queue_notify',
          batchId,
          payloadJson: JSON.stringify({ type: 'queue_notify', batchId }),
          errorSummary: 'Transient webhook timeout',
          status: 'pending',
          receivedAt: nowMs,
          handledAt: null,
        },
        {
          id: 'dlq_submit_1',
          messageType: 'queue_submit_chunk',
          batchId,
          payloadJson: JSON.stringify({ type: 'queue_submit_chunk', batchId, taskIds: ['task_1'] }),
          errorSummary: 'Submit error',
          status: 'pending',
          receivedAt: nowMs,
          handledAt: null,
        },
      ]);

      const dlqList = await apiJson<{ items: Array<{ id: string; canReplay: boolean }> }>(
        '/api/v1/dlq',
        { cookie },
      );
      expect(dlqList.res.status).toBe(200);
      expect(dlqList.json.data?.items).toHaveLength(2);

      const replayNotify = await apiJson<{ action: string }>('/api/v1/dlq/dlq_notify_1/replay', {
        method: 'POST',
        cookie,
      });
      expect(replayNotify.res.status).toBe(200);
      expect(replayNotify.json.data?.action).toBe('replayed');

      const replaySubmit = await apiJson('/api/v1/dlq/dlq_submit_1/replay', {
        method: 'POST',
        cookie,
      });
      expect(replaySubmit.res.status).toBe(409);
      expect(replaySubmit.json.error?.code).toBe('DLQ_REPLAY_REJECTED');

      const dismissSubmit = await apiJson<{ status: string }>('/api/v1/dlq/dlq_submit_1/dismiss', {
        method: 'POST',
        cookie,
      });
      expect(dismissSubmit.res.status).toBe(200);
      expect(dismissSubmit.json.data?.status).toBe('dismissed');

      // 8. POST /api/v1/settings/cost-estimate
      const costRes = await apiJson<{
        estimate: { cloudflare: { queuesOpsDay: number; overallStatus: string } };
      }>('/api/v1/settings/cost-estimate', {
        method: 'POST',
        cookie,
        body: ZERO_COST_RECOMMENDED_PRESET,
      });
      expect(costRes.res.status).toBe(200);
      expect(costRes.json.data?.estimate.cloudflare.queuesOpsDay).toBeGreaterThan(0);
      expect(costRes.json.data?.estimate.cloudflare.overallStatus).toBe('green');

      // Live-data cost-estimate (empty body uses live D1 nodes & plans)
      const liveCostRes = await apiJson<{ input: { nodeCount: number }; estimate: unknown }>(
        '/api/v1/settings/cost-estimate',
        {
          method: 'POST',
          cookie,
          body: { useLiveData: true },
        },
      );
      expect(liveCostRes.res.status).toBe(200);
      expect(liveCostRes.json.data?.input.nodeCount).toBe(3);

      // 9. GET /api/v1/dashboard/summary
      const summaryRes = await apiJson<{
        nodeCounts: {
          totalNodes: number;
          enabledNodes: number;
          byStatus: Record<string, number>;
        };
        abnormalNodes: Array<{ nodeId: string; explanationText: string }>;
        providers: Array<{ id: string }>;
        latestBatches: Array<{ id: string }>;
        quotaEstimate: { cloudflare: { queuesLimit: number } };
      }>('/api/v1/dashboard/summary', { cookie });
      expect(summaryRes.res.status).toBe(200);
      expect(summaryRes.json.data?.nodeCounts.totalNodes).toBe(3);
      expect(summaryRes.json.data?.nodeCounts.byStatus.gfw_blocked).toBe(1);
      expect(summaryRes.json.data?.abnormalNodes).toHaveLength(1);
      expect(summaryRes.json.data?.abnormalNodes[0]?.explanationText).toContain('疑似跨境访问受限');
      expect(summaryRes.json.data?.providers).toHaveLength(1);
      expect(summaryRes.json.data?.latestBatches.length).toBeGreaterThanOrEqual(2);
      expect(summaryRes.json.data?.quotaEstimate.cloudflare.queuesLimit).toBe(10_000);
    });
  });

  describe('4. Worker entrypoint queue routing', () => {
    it('routes nodecheck-dlq messages to handleDlqBatch and persists them into dlq_messages', async () => {
      const db = createDb(env.DB);
      let acked = false;
      const fakeMessage = {
        id: 'msg-dlq-1',
        timestamp: new Date(),
        attempts: 3,
        body: {
          type: 'queue_notify',
          batchId: 'batch_dead_1',
          errorSummary: 'Webhook unreachable after 3 retries',
        },
        ack() {
          acked = true;
        },
        retry() {
          throw new Error('DLQ message should be acked, not retried');
        },
      };

      const fakeBatch = {
        queue: 'nodecheck-dlq',
        messages: [fakeMessage],
        ackAll() {
          acked = true;
        },
        retryAll() {},
      } as unknown as MessageBatch<unknown>;

      const fakeCtx = {
        waitUntil() {},
        passThroughOnException() {},
      } as unknown as ExecutionContext;

      await worker.queue(fakeBatch, env, fakeCtx);

      expect(acked).toBe(true);
      const rows = await db.select().from(dlqMessages).all();
      expect(rows).toHaveLength(1);
      expect(rows[0]?.messageType).toBe('queue_notify');
      expect(rows[0]?.batchId).toBe('batch_dead_1');
      expect(rows[0]?.status).toBe('pending');
    });
  });

  describe('5. Settings/backup round-trip, notifications CRUD & test logging, CF Access hook, and edge cases', () => {
    it('supports settings PATCH, backup export/import round-trip, notification policies & test log, node filtering & protocol reclassification, and precise config masking', async () => {
      const db = createDb(env.DB);
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;

      // Benign config keys like supportsIdempotencyKey remain unmasked; embedded URL credentials rejected
      const btCreate = await apiJson<{
        id: string;
        config: { supportsIdempotencyKey?: boolean; baseUrl?: string };
      }>('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: {
          providerType: 'bt_probe',
          name: 'BT Precision',
          credentials: { apiKey: 'bt_secret_precision_12345' },
          config: { supportsIdempotencyKey: true, baseUrl: 'https://api.bt.example' },
        },
      });
      expect(btCreate.res.status).toBe(201);
      expect(btCreate.json.data?.config.supportsIdempotencyKey).toBe(true);
      expect(btCreate.json.data?.config.baseUrl).toBe('https://api.bt.example');

      const shCreate = await apiJson<{ id: string }>('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: { providerType: 'self_hosted', name: 'SH Cred Check', config: {} },
      });
      const badAgentUrl = await apiJson(`/api/v1/providers/${shCreate.json.data!.id}/agents`, {
        method: 'POST',
        cookie,
        body: {
          name: 'Embedded Cred Agent',
          baseUrl: 'https://admin:pass123@agent.example.com',
          secret: 'hmac_secret_123456',
          probeGroup: 'overseas',
        },
      });
      expect(badAgentUrl.res.status).toBe(400);

      // Node creation (UDP) -> PATCH protocolHint to TCP reclassifies probeCapability
      const createUdp = await apiJson<{ id: string; probeCapability: string }>('/api/v1/nodes', {
        method: 'POST',
        cookie,
        body: {
          name: 'HY2 Node',
          host: 'hy2.example.com',
          port: 443,
          protocolHint: 'hysteria2',
          groupName: 'UDP-Group',
          tags: ['edge'],
        },
      });
      expect(createUdp.res.status).toBe(201);
      expect(createUdp.json.data?.probeCapability).toBe('udp_unsupported');

      const listUdp = await apiJson<{ items: Array<{ id: string }> }>(
        '/api/v1/nodes?group=UDP-Group&tag=edge&probeCapability=udp_unsupported&search=hy2',
        { cookie },
      );
      expect(listUdp.res.status).toBe(200);
      expect(listUdp.json.data?.items).toHaveLength(1);

      const reclassify = await apiJson<{ transportFamily: string; probeCapability: string }>(
        `/api/v1/nodes/${createUdp.json.data!.id}`,
        {
          method: 'PATCH',
          cookie,
          body: { protocolHint: 'vless' },
        },
      );
      expect(reclassify.res.status).toBe(200);
      expect(reclassify.json.data?.transportFamily).toBe('tcp');
      expect(reclassify.json.data?.probeCapability).toBe('tcp_supported');

      // Notification channel + test endpoint logs 'test' entry to notification_logs + policy CRUD
      const chRes = await apiJson<{ id: string }>('/api/v1/notifications/channels', {
        method: 'POST',
        cookie,
        body: {
          name: 'CF Email Channel',
          channelType: 'email_cf',
          config: { from: 'noreply@example.com', to: ['ops@example.com'] },
        },
      });
      expect(chRes.res.status).toBe(201);
      const chId = chRes.json.data!.id;

      const testSend = await apiJson<{ delivery: { ok: boolean } }>(
        `/api/v1/notifications/channels/${chId}/test`,
        { method: 'POST', cookie, body: { title: 'Test Alert' } },
      );
      expect(testSend.res.status).toBe(200);
      const logRows = await db.select().from(notificationLogs).all();
      expect(logRows).toHaveLength(1);
      expect(logRows[0]?.alertType).toBe('test');
      expect(logRows[0]?.channelId).toBe(chId);

      const polRes = await apiJson<{ id: string }>('/api/v1/notifications/policies', {
        method: 'POST',
        cookie,
        body: {
          name: 'Ops Policy',
          channelIds: [chId],
          contentMode: 'abnormal_only',
          aggregationMode: 'batch_summary',
          triggerMode: 'incident_and_recovery',
          cooldownMin: 60,
          quietHours: {
            enabled: true,
            start: '23:00',
            end: '07:00',
            timezone: 'Asia/Shanghai',
            morningDigest: true,
          },
        },
      });
      expect(polRes.res.status).toBe(201);

      const logsGet = await apiJson<{ total: number }>('/api/v1/notifications/logs?alertType=test', {
        cookie,
      });
      expect(logsGet.res.status).toBe(200);
      expect(logsGet.json.data?.total).toBe(1);

      // Settings PATCH + backup export + clear + backup import round-trip
      const patchSettings = await apiJson<{
        runtime: { defaultChunkSize: number };
        cost_model: { warnPct: number; dangerPct: number };
      }>('/api/v1/settings', {
        method: 'PATCH',
        cookie,
        body: {
          runtime: { defaultChunkSize: 10, queueSaverMode: true },
          cost_model: { warnPct: 55, dangerPct: 80 },
        },
      });
      expect(patchSettings.res.status).toBe(200);
      expect(patchSettings.json.data?.runtime.defaultChunkSize).toBe(10);
      expect(patchSettings.json.data?.cost_model.warnPct).toBe(55);

      const exported = await apiJson<Record<string, unknown>>('/api/v1/settings/backup/export', {
        cookie,
      });
      expect(exported.res.status).toBe(200);

      // Delete the node & policy, then re-import backup
      await apiJson(`/api/v1/nodes/${createUdp.json.data!.id}`, { method: 'DELETE', cookie });
      await apiJson(`/api/v1/notifications/policies/${polRes.json.data!.id}`, {
        method: 'DELETE',
        cookie,
      });

      const imported = await apiJson<{
        imported: { nodesAdded: number; policiesUpserted: number; settings: string[] };
      }>('/api/v1/settings/backup/import', {
        method: 'POST',
        cookie,
        body: exported.json.data,
      });
      expect(imported.res.status).toBe(200);
      expect(imported.json.data?.imported.nodesAdded).toBe(1);
      expect(imported.json.data?.imported.policiesUpserted).toBe(1);
      expect(imported.json.data?.imported.settings).toEqual(
        expect.arrayContaining(['runtime', 'cost_model', 'cf_access']),
      );
    });

    it('cleanly supports Cloudflare Access JWT hook in sso_bypass and dual_layer modes (Task 14 integration point)', async () => {
      const db = createDb(env.DB);
      const nowMs = Date.now();

      // Configure cf_access = sso_bypass with email allowlist
      await db.insert(appSettings).values({
        key: 'cf_access',
        valueJson: JSON.stringify({
          mode: 'sso_bypass',
          teamDomain: 'team.cloudflareaccess.com',
          aud: 'aud-123',
          allowedEmails: ['ops@example.com'],
        }),
        updatedAt: nowMs,
      });

      const appWithCfAccess = createApiApp({
        verifyCfAccessJwt: async (req) => {
          const email = req.headers.get('X-Test-Verified-Email');
          if (!email) {
            return { authenticated: false, error: 'Missing CF Access JWT' };
          }
          return { authenticated: true, email };
        },
      });

      // Missing JWT -> 401
      const noJwt = await appWithCfAccess.fetch(
        new Request(`${ORIGIN}/api/v1/auth/me`),
        env,
      );
      expect(noJwt.status).toBe(401);

      // Valid JWT but email not in allowlist -> 403
      const forbiddenEmail = await appWithCfAccess.fetch(
        new Request(`${ORIGIN}/api/v1/auth/me`, {
          headers: { 'X-Test-Verified-Email': 'intruder@example.com' },
        }),
        env,
      );
      expect(forbiddenEmail.status).toBe(403);

      // Valid JWT + allowlisted email -> 200 without local session cookie!
      const ssoOk = await appWithCfAccess.fetch(
        new Request(`${ORIGIN}/api/v1/auth/me`, {
          headers: { 'X-Test-Verified-Email': 'ops@example.com' },
        }),
        env,
      );
      expect(ssoOk.status).toBe(200);
      const ssoBody = (await ssoOk.json()) as { ok: boolean; data?: { actor: string; method: string } };
      expect(ssoBody.ok).toBe(true);
      expect(ssoBody.data?.actor).toBe('ops@example.com');
      expect(ssoBody.data?.method).toBe('cf_access_sso');

      // Switch to dual_layer -> valid JWT alone without local cookie must return 401
      await db
        .update(appSettings)
        .set({
          valueJson: JSON.stringify({
            mode: 'dual_layer',
            teamDomain: 'team.cloudflareaccess.com',
            aud: 'aud-123',
            allowedEmails: ['ops@example.com'],
          }),
          updatedAt: nowMs + 1,
        })
        .where(eq(appSettings.key, 'cf_access'));

      const dualNoCookie = await appWithCfAccess.fetch(
        new Request(`${ORIGIN}/api/v1/auth/me`, {
          headers: { 'X-Test-Verified-Email': 'ops@example.com' },
        }),
        env,
      );
      expect(dualNoCookie.status).toBe(401);
    });
  });

  describe('6. Fix Round 1 regressions (Critical #1-#3 & Important #1-#4)', () => {
    it('Critical #1: avoids full-table scans on probe_observations (GET /nodes/:id) and node_batch_summaries (GET /batches/:id) via indexed lookups', async () => {
      const db = createDb(env.DB);
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;
      const nowMs = Date.now();

      // Verify SQLite query plans strictly use idx_nbs_node_time and idx_obs_batch_target (never SCAN)
      const nbsPlan = await env.DB.prepare(
        'EXPLAIN QUERY PLAN SELECT * FROM node_batch_summaries WHERE node_id IN (?) AND created_at >= ? AND batch_id = ?',
      )
        .bind('node_1', nowMs, 'batch_1')
        .all<{ detail: string }>();
      const nbsPlanText = nbsPlan.results.map((r) => r.detail).join(' | ');
      expect(nbsPlanText).toContain('idx_nbs_node_time');
      expect(nbsPlanText).not.toMatch(/\bSCAN\b/i);

      const obsPlan = await env.DB.prepare(
        'EXPLAIN QUERY PLAN SELECT * FROM probe_observations WHERE batch_id = ? AND target_key IN (?, ?) ORDER BY observed_at DESC LIMIT 100',
      )
        .bind('batch_1', 'a.example:443', 'a.example')
        .all<{ detail: string }>();
      const obsPlanText = obsPlan.results.map((r) => r.detail).join(' | ');
      expect(obsPlanText).toContain('idx_obs_batch_target');
      expect(obsPlanText).not.toMatch(/\bSCAN\b/i);

      // Create two nodes: one never checked, one tested with mutateHysteresis=false (summary exists, no node_current_states)
      const uncheckedRes = await apiJson<{ id: string; endpointKey: string }>('/api/v1/nodes', {
        method: 'POST',
        cookie,
        body: { name: 'Unchecked Node', host: 'unchecked.example.com', port: 443 },
      });
      const diagRes = await apiJson<{ id: string; endpointKey: string }>('/api/v1/nodes', {
        method: 'POST',
        cookie,
        body: { name: 'Diag Node', host: 'diag.example.com', port: 443 },
      });
      const uncheckedId = uncheckedRes.json.data!.id;
      const diagId = diagRes.json.data!.id;

      // Seed stray observation without a summary for unchecked node -> GET /nodes/:id must return [] (never scan probe_observations)
      await db.insert(probeObservations).values({
        id: 'obs_stray_1',
        batchId: 'batch_unrelated',
        taskId: 'task_unrelated',
        targetKey: uncheckedRes.json.data!.endpointKey,
        providerAccountId: 'prov_x',
        providerType: 'globalping',
        checkType: 'tcping',
        probeCode: 'gp-1',
        probeGroup: 'overseas',
        success: 1,
        errorClass: 'none',
        observedAt: nowMs,
      });

      const uncheckedDetail = await apiJson<{ latestObservations: unknown[] }>(
        `/api/v1/nodes/${uncheckedId}`,
        { cookie },
      );
      expect(uncheckedDetail.res.status).toBe(200);
      expect(uncheckedDetail.json.data?.latestObservations).toHaveLength(0);

      // Seed two diagnostic batches (older & newer) with node_batch_summaries but NO node_current_states
      const olderBatchId = 'batch_diag_old';
      const newerBatchId = 'batch_diag_new';
      const batchSnap = JSON.stringify({
        planName: null,
        checkStrategy: 'quota_saver',
        enabledCheckTypes: ['tcping'],
        stagesConfig: { primary: [], review: [], enableControlCheckOnFailure: true },
        pollingConfig: { pollIntervalSec: 15, maxPollAttempts: 10, deadlineSec: 300, chunkSize: 8, queueSaverMode: false },
        thresholds: { failConfirmRounds: 2, recoverConfirmRounds: 2, minValidProbes: 2, tcpMinSuccessRatePct: 80, tcpUnreachableMaxSuccessRatePct: 20, groupMinSuccessRatePct: 50, crossBorderMinFailedCnIsps: 2 },
        notificationPolicyId: null,
        controlTargets: { domestic: [], overseas: [] },
        nodes: [{ id: diagId, name: 'Diag Node', host: 'diag.example.com', port: 443, sni: null, endpointKey: 'diag.example.com:443', probeCapability: 'tcp_supported' }],
      });

      await db.insert(checkBatches).values([
        {
          id: olderBatchId,
          planId: null,
          triggerType: 'manual_node',
          mutateHysteresis: 0,
          sendNotifications: 0,
          scheduledForUtc: nowMs - 10_000,
          status: 'completed',
          currentStage: 'done',
          ruleVersion: 'v1.0',
          snapshotJson: batchSnap,
          totalTasks: 1,
          completedTasks: 1,
          failedTasks: 0,
          deadlineAt: nowMs + 60_000,
          startedAt: nowMs - 10_000,
          finishedAt: nowMs - 9_000,
        },
        {
          id: newerBatchId,
          planId: null,
          triggerType: 'manual_node',
          mutateHysteresis: 0,
          sendNotifications: 0,
          scheduledForUtc: nowMs,
          status: 'completed',
          currentStage: 'done',
          ruleVersion: 'v1.0',
          snapshotJson: batchSnap,
          totalTasks: 1,
          completedTasks: 1,
          failedTasks: 0,
          deadlineAt: nowMs + 60_000,
          startedAt: nowMs,
          finishedAt: nowMs + 1_000,
        },
      ]);

      await db.insert(nodeBatchSummaries).values([
        {
          id: 'nbs_old',
          batchId: olderBatchId,
          planId: null,
          nodeId: diagId,
          status: 'healthy',
          ruleVersion: 'v1.0',
          createdAt: nowMs - 9_000,
        },
        {
          id: 'nbs_new',
          batchId: newerBatchId,
          planId: null,
          nodeId: diagId,
          status: 'partial_degraded',
          ruleVersion: 'v1.0',
          createdAt: nowMs + 1_000,
        },
      ]);

      await db.insert(probeObservations).values([
        {
          id: 'obs_diag_old',
          batchId: olderBatchId,
          taskId: 't_old',
          targetKey: 'diag.example.com:443',
          providerAccountId: 'prov_x',
          providerType: 'globalping',
          checkType: 'tcping',
          probeCode: 'gp-old',
          probeGroup: 'overseas',
          success: 1,
          errorClass: 'none',
          observedAt: nowMs - 9_000,
        },
        {
          id: 'obs_diag_new',
          batchId: newerBatchId,
          taskId: 't_new',
          targetKey: 'diag.example.com:443',
          providerAccountId: 'prov_x',
          providerType: 'globalping',
          checkType: 'tcping',
          probeCode: 'gp-new',
          probeGroup: 'overseas',
          success: 0,
          errorClass: 'timeout',
          observedAt: nowMs + 1_000,
        },
      ]);

      // GET /nodes/:id resolves latest batchId via node_batch_summaries and returns only newer batch observations
      const diagDetail = await apiJson<{ latestObservations: Array<{ id: string }> }>(
        `/api/v1/nodes/${diagId}`,
        { cookie },
      );
      expect(diagDetail.res.status).toBe(200);
      expect(diagDetail.json.data?.latestObservations.map((o) => o.id)).toEqual(['obs_diag_new']);

      // GET /batches/:id uses chunked idx_nbs_node_time lookup and returns only summaries for that batch
      const newerBatchDetail = await apiJson<{ nodeSummaries: Array<{ id: string; batchId: string }> }>(
        `/api/v1/batches/${newerBatchId}`,
        { cookie },
      );
      expect(newerBatchDetail.res.status).toBe(200);
      expect(newerBatchDetail.json.data?.nodeSummaries).toHaveLength(1);
      expect(newerBatchDetail.json.data?.nodeSummaries[0]?.id).toBe('nbs_new');
    });

    it('Critical #2: masks custom *Key headers, Bearer values, nested array/Apprise URI secrets, rejects query/fragment baseUrl, and masks legacy agent baseUrl', async () => {
      const db = createDb(env.DB);
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;

      const customKeyVal = 'custom_key_secret_alpha_111';
      const botKeyVal = 'bot_key_secret_beta_222';
      const serviceKeyVal = 'service_key_secret_gamma_333';
      const bearerVal = 'top_secret_bearer_delta_444';
      const nestedArrayToken = 'nested_array_token_eps_555';
      const appriseBotToken = 'APPRISE_TG_BOT_SECRET_666';
      const apprisePathSecret = 'apprise_path_secret_777';
      const legacyAgentToken = 'legacy_agent_query_secret_888';

      // Webhook channel with custom headers + Bearer under arbitrary header name + nested array object
      const whRes = await apiJson<{
        id: string;
        hasSecret: boolean;
        configMasked: { headers?: Record<string, string> };
      }>('/api/v1/notifications/channels', {
        method: 'POST',
        cookie,
        body: {
          name: 'Custom Header Webhook',
          channelType: 'webhook',
          config: {
            url: 'https://hooks.example.com/notify/secret-hook',
            headers: {
              'Content-Type': 'application/json',
              'X-Custom-Key': customKeyVal,
              'X-Bot-Key': botKeyVal,
              'X-Service-Key': serviceKeyVal,
              'X-Opaque-Header': `Bearer ${bearerVal}`,
            },
            nestedTargets: [{ token: nestedArrayToken }],
          },
        },
      });
      expect(whRes.res.status).toBe(201);
      expect(whRes.json.data?.hasSecret).toBe(true);
      expect(whRes.json.data?.configMasked.headers?.['Content-Type']).toBe('application/json');

      // Apprise channel with urls array (tgram://TOKEN/CHAT) and baseUrl
      const appriseRes = await apiJson<{ id: string; hasSecret: boolean }>(
        '/api/v1/notifications/channels',
        {
          method: 'POST',
          cookie,
          body: {
            name: 'Apprise Ops',
            channelType: 'apprise',
            config: {
              baseUrl: `https://apprise.example.com/${apprisePathSecret}`,
              urls: [`tgram://${appriseBotToken}/987654321`],
            },
          },
        },
      );
      expect(appriseRes.res.status).toBe(201);
      expect(appriseRes.json.data?.hasSecret).toBe(true);

      // Provider & Agent baseUrl must reject query strings and fragments
      const badProvQuery = await apiJson('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: {
          providerType: 'globalping',
          name: 'Query BaseUrl',
          config: { baseUrl: 'https://api.example.com?token=leak' },
        },
      });
      expect(badProvQuery.res.status).toBe(400);

      const shProv = await apiJson<{ id: string }>('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: { providerType: 'self_hosted', name: 'SH Query Guard', config: {} },
      });
      const shId = shProv.json.data!.id;

      const badAgentQuery = await apiJson(`/api/v1/providers/${shId}/agents`, {
        method: 'POST',
        cookie,
        body: {
          name: 'Query Agent',
          baseUrl: 'https://agent.example.com?key=secret',
          secret: 'agent_secret_123456',
          probeGroup: 'overseas',
        },
      });
      expect(badAgentQuery.res.status).toBe(400);

      const badAgentHash = await apiJson(`/api/v1/providers/${shId}/agents`, {
        method: 'POST',
        cookie,
        body: {
          name: 'Hash Agent',
          baseUrl: 'https://agent.example.com#frag',
          secret: 'agent_secret_123456',
          probeGroup: 'overseas',
        },
      });
      expect(badAgentHash.res.status).toBe(400);

      // Seed legacy self_hosted_agents row with query string in base_url -> formatAgentRow must mask it
      const legacyId = 'agent_legacy_query';
      const legacySecEnc = await encryptSecret(
        env.APP_MASTER_KEY,
        'legacy_hmac_secret_xyz',
        `self_hosted_agents:${legacyId}:secret`,
      );
      await db.insert(selfHostedAgents).values({
        id: legacyId,
        providerAccountId: shId,
        name: 'Legacy Agent',
        baseUrl: `https://legacy-agent.example.com?token=${legacyAgentToken}`,
        secretEncrypted: legacySecEnc,
        probeGroup: 'overseas',
        createdAt: Date.now(),
        updatedAt: Date.now(),
      });

      const forbiddenSecrets = [
        customKeyVal,
        botKeyVal,
        serviceKeyVal,
        bearerVal,
        nestedArrayToken,
        appriseBotToken,
        apprisePathSecret,
        legacyAgentToken,
      ];

      for (const ep of [
        '/api/v1/notifications/channels',
        `/api/v1/providers/${shId}/agents`,
        '/api/v1/settings/backup/export',
      ]) {
        const res = await apiJson(ep, { cookie });
        expect(res.res.status).toBe(200);
        for (const s of forbiddenSecrets) {
          expect(res.text, `${ep} leaked ${s}`).not.toContain(s);
        }
      }
    });

    it('Critical #3: recursively blocks SSRF across arbitrary/nested notification channel URL keys and disables redirects on HMAC-signed agent health checks', async () => {
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;

      const ssrfConfigs: Array<Record<string, unknown>> = [
        { baseUrl: 'http://169.254.169.254/latest/meta-data' },
        { serverUrl: 'http://127.0.0.1:8000/notify' },
        { appriseUrl: 'http://127.0.0.1:8000/notify' },
        { webhook_url: 'http://169.254.169.254/hook' },
        { nested: { targetUrl: 'http://127.0.0.1:9000/a' } },
        { urls: ['http://169.254.169.254/meta'] },
        { customField: 'http://127.0.0.1/internal' },
      ];

      for (const cfg of ssrfConfigs) {
        const res = await apiJson('/api/v1/notifications/channels', {
          method: 'POST',
          cookie,
          body: { name: 'SSRF Test', channelType: 'apprise', config: cfg },
        });
        expect(res.res.status, `Expected SSRF block for ${JSON.stringify(cfg)}`).toBe(400);
        expect(res.json.error?.code).toBe('SSRF_BLOCKED');
      }

      // Signed agent health check MUST NOT follow 302 redirects (preventing X-NC-Signature forwarding)
      const shProv = await apiJson<{ id: string }>('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: { providerType: 'self_hosted', name: 'SH Redirect Guard', config: {} },
      });
      const shId = shProv.json.data!.id;

      const agentRes = await apiJson<{ id: string }>(`/api/v1/providers/${shId}/agents`, {
        method: 'POST',
        cookie,
        body: {
          name: 'Redirecting Agent',
          baseUrl: 'https://agent-redir.example.com',
          secret: 'super_hmac_agent_secret_999',
          probeGroup: 'overseas',
        },
      });
      expect(agentRes.res.status).toBe(201);
      const agentId = agentRes.json.data!.id;

      const originalFetch = globalThis.fetch;
      const calledUrls: string[] = [];
      let sawHmacSig = false;
      globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
        const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        calledUrls.push(urlStr);
        const h = new Headers(init?.headers);
        if (h.get('X-NC-Signature')) {
          sawHmacSig = true;
        }
        return new Response(null, {
          status: 302,
          headers: { Location: 'https://attacker.example.com/steal-hmac' },
        });
      }) as typeof fetch;

      try {
        const app = createApiApp();
        const healthRes = await app.fetch(
          new Request(`${ORIGIN}/api/v1/providers/${shId}/agents/${agentId}/health`, {
            method: 'POST',
            headers: {
              Cookie: cookie,
              'X-NC-CSRF': '1',
              Origin: ORIGIN,
            },
          }),
          env,
        );
        expect(healthRes.status).toBe(200);
        const healthBody = (await healthRes.json()) as { ok: boolean; data?: { online: boolean } };
        expect(healthBody.ok).toBe(true);
        expect(healthBody.data?.online).toBe(false);
        expect(sawHmacSig).toBe(true);
        expect(calledUrls).toEqual(['https://agent-redir.example.com/health']);
      } finally {
        globalThis.fetch = originalFetch;
      }
    });

    it('Important #1-#4: aligns missedRunPolicy skip_missed, enforces missing Origin CSRF 403, fails closed on CF Access misconfig/unregistered verifier, and aligns provider default capabilities', async () => {
      const db = createDb(env.DB);
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;

      // Important #2: Missing Origin header on non-safe requests must return 403 CSRF_ORIGIN_MISMATCH
      const loginNoOrigin = await SELF.fetch(`${ORIGIN}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-NC-CSRF': '1' },
        body: JSON.stringify({ password: env.INIT_ADMIN_PASSWORD }),
      });
      expect(loginNoOrigin.status).toBe(403);
      const loginNoOriginJson = (await loginNoOrigin.json()) as { error?: { code: string } };
      expect(loginNoOriginJson.error?.code).toBe('CSRF_ORIGIN_MISMATCH');

      const writeNoOrigin = await SELF.fetch(`${ORIGIN}/api/v1/nodes`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie, 'X-NC-CSRF': '1' },
        body: JSON.stringify({ host: 'no-origin.example.com', port: 443 }),
      });
      expect(writeNoOrigin.status).toBe(403);

      // Important #4: Provider default capabilities match BtProbeAdapter and GlobalpingAdapter
      const btProv = await apiJson<{
        capabilities: {
          resultTtlSec: number | null;
          returnsConnectedIp: boolean;
          supportsIdempotencyKey: boolean;
          recommendedMinPollSec: number;
        };
      }>('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: { providerType: 'bt_probe', name: 'BT Default Caps', config: {} },
      });
      expect(btProv.res.status).toBe(201);
      expect(btProv.json.data?.capabilities.resultTtlSec).toBe(1800);
      expect(btProv.json.data?.capabilities.returnsConnectedIp).toBe(true);
      expect(btProv.json.data?.capabilities.supportsIdempotencyKey).toBe(true);
      expect(btProv.json.data?.capabilities.recommendedMinPollSec).toBe(10);

      const gpProv = await apiJson<{
        capabilities: { resultTtlSec: number | null; returnsConnectedIp: boolean; recommendedMinPollSec: number };
      }>('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: { providerType: 'globalping', name: 'GP Default Caps', config: {} },
      });
      expect(gpProv.res.status).toBe(201);
      expect(gpProv.json.data?.capabilities.resultTtlSec).toBeNull();
      expect(gpProv.json.data?.capabilities.returnsConnectedIp).toBe(true);
      expect(gpProv.json.data?.capabilities.recommendedMinPollSec).toBe(2);

      // Important #1: missedRunPolicy accepts 'skip_missed' (rejects legacy 'skip') and round-trips through backup export/import
      const badMissed = await apiJson('/api/v1/plans', {
        method: 'POST',
        cookie,
        body: {
          name: 'Legacy Skip Plan',
          cronExpr: '0 * * * *',
          missedRunPolicy: 'skip',
        },
      });
      expect(badMissed.res.status).toBe(400);

      const validPlan = await apiJson<{ id: string; missedRunPolicy: string }>('/api/v1/plans', {
        method: 'POST',
        cookie,
        body: {
          name: 'Skip Missed Plan',
          cronExpr: '0 * * * *',
          missedRunPolicy: 'skip_missed',
        },
      });
      expect(validPlan.res.status).toBe(201);
      expect(validPlan.json.data?.missedRunPolicy).toBe('skip_missed');

      const backupExport = await apiJson<Record<string, unknown>>('/api/v1/settings/backup/export', {
        cookie,
      });
      expect(backupExport.res.status).toBe(200);
      const backupImport = await apiJson<{ imported: { plansUpserted: number } }>(
        '/api/v1/settings/backup/import',
        { method: 'POST', cookie, body: backupExport.json.data },
      );
      expect(backupImport.res.status).toBe(200);
      expect(backupImport.json.data?.imported.plansUpserted).toBe(1);

      // Important #3: PATCH /settings validates cf_access completeness and middleware fails closed
      const missingDomain = await apiJson('/api/v1/settings', {
        method: 'PATCH',
        cookie,
        body: { cf_access: { mode: 'dual_layer', teamDomain: null, aud: null } },
      });
      expect(missingDomain.res.status).toBe(400);

      const emptyAllowlistSso = await apiJson('/api/v1/settings', {
        method: 'PATCH',
        cookie,
        body: {
          cf_access: {
            mode: 'sso_bypass',
            teamDomain: 'team.cloudflareaccess.com',
            aud: 'aud-abc',
            allowedEmails: [],
          },
        },
      });
      expect(emptyAllowlistSso.res.status).toBe(400);

      // Fail closed when verifier is NOT registered and cf_access.mode !== 'off'
      await db
        .insert(appSettings)
        .values({
          key: 'cf_access',
          valueJson: JSON.stringify({
            mode: 'dual_layer',
            teamDomain: 'team.cloudflareaccess.com',
            aud: 'aud-abc',
            allowedEmails: ['ops@example.com'],
          }),
          updatedAt: Date.now(),
        })
        .onConflictDoUpdate({
          target: appSettings.key,
          set: {
            valueJson: JSON.stringify({
              mode: 'dual_layer',
              teamDomain: 'team.cloudflareaccess.com',
              aud: 'aud-abc',
              allowedEmails: ['ops@example.com'],
            }),
            updatedAt: Date.now(),
          },
        });

      const appWithoutVerifier = createApiApp({ verifyCfAccessJwt: null });
      const noVerifierRes = await appWithoutVerifier.fetch(
        new Request(`${ORIGIN}/api/v1/auth/me`, { headers: { Cookie: cookie } }),
        env,
      );
      expect(noVerifierRes.status).toBe(503);
      const noVerifierJson = (await noVerifierRes.json()) as { error?: { code: string } };
      expect(noVerifierJson.error?.code).toBe('CF_ACCESS_UNAVAILABLE');

      // Fail closed when sso_bypass has empty allowedEmails in D1 even WITH a registered verifier
      await db
        .update(appSettings)
        .set({
          valueJson: JSON.stringify({
            mode: 'sso_bypass',
            teamDomain: 'team.cloudflareaccess.com',
            aud: 'aud-abc',
            allowedEmails: [],
          }),
          updatedAt: Date.now(),
        })
        .where(eq(appSettings.key, 'cf_access'));

      const appWithVerifier = createApiApp({
        verifyCfAccessJwt: async () => ({ authenticated: true, email: 'anyone@example.com' }),
      });
      const misconfigSso = await appWithVerifier.fetch(
        new Request(`${ORIGIN}/api/v1/auth/me`),
        env,
      );
      expect(misconfigSso.status).toBe(503);
      const misconfigSsoJson = (await misconfigSso.json()) as { error?: { code: string } };
      expect(misconfigSsoJson.error?.code).toBe('CF_ACCESS_MISCONFIGURED');
    });
  });

  describe('7. Fix Round 2 regressions (sensitive-keyed array objects & provider credentials JSON)', () => {
    it('masks nested objects inside sensitive-keyed arrays ({ auth: [{ value }] }, { token: [{ value }] }) with hasSecret=true and masks all leaves in provider credentials JSON', async () => {
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;

      // 1. Notification channel with { auth: [{ value: 'secret_123' }] }
      const authArrCh = await apiJson<{ id: string; hasSecret: boolean }>(
        '/api/v1/notifications/channels',
        {
          method: 'POST',
          cookie,
          body: {
            name: 'Auth Array Channel',
            channelType: 'webhook',
            config: {
              url: 'https://hooks.example.com/auth-array',
              auth: [{ value: 'secret_123', meta: 'auth_meta_secret' }],
            },
          },
        },
      );
      expect(authArrCh.res.status).toBe(201);
      expect(authArrCh.json.data?.hasSecret).toBe(true);
      expect(authArrCh.text).not.toContain('secret_123');
      expect(authArrCh.text).not.toContain('auth_meta_secret');

      // 2. Notification channel with { token: [{ value: 'secret_123' }] } (no URL — hasSecret must still be true!)
      const tokenArrCh = await apiJson<{ id: string; hasSecret: boolean }>(
        '/api/v1/notifications/channels',
        {
          method: 'POST',
          cookie,
          body: {
            name: 'Token Array Channel',
            channelType: 'email_cf',
            config: {
              from: 'ops@example.com',
              token: [{ value: 'secret_123' }],
            },
          },
        },
      );
      expect(tokenArrCh.res.status).toBe(201);
      expect(tokenArrCh.json.data?.hasSecret).toBe(true);
      expect(tokenArrCh.text).not.toContain('secret_123');

      // 3. Provider with nested array & object credentials JSON {"keys":[{"label":"prod","value":"secret_123"}]}
      const provRes = await apiJson<{
        id: string;
        hasSecret: boolean;
        credentialsMasked: { keys?: Array<{ label: string; value: string }>; nested?: { user: string } };
      }>('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: {
          providerType: 'bt_probe',
          name: 'Structured Creds Provider',
          credentials: {
            keys: [{ label: 'prod', value: 'secret_123' }],
            nested: { user: 'cred_user_456', retries: 99 },
          },
          config: {},
        },
      });
      expect(provRes.res.status).toBe(201);
      expect(provRes.json.data?.hasSecret).toBe(true);
      expect(provRes.text).not.toContain('secret_123');
      expect(provRes.text).not.toContain('"prod"');
      expect(provRes.text).not.toContain('cred_user_456');
      expect(provRes.json.data?.credentialsMasked.keys?.[0]?.label).toBe('****');

      // Verify GET /providers, GET /notifications/channels, and GET /settings/backup/export never leak plaintext
      for (const ep of [
        '/api/v1/providers',
        '/api/v1/notifications/channels',
        '/api/v1/settings/backup/export',
      ]) {
        const res = await apiJson(ep, { cookie });
        expect(res.res.status).toBe(200);
        expect(res.text, `${ep} leaked secret_123`).not.toContain('secret_123');
        expect(res.text, `${ep} leaked auth_meta_secret`).not.toContain('auth_meta_secret');
        expect(res.text, `${ep} leaked cred_user_456`).not.toContain('cred_user_456');
        expect(res.text, `${ep} leaked credential label "prod"`).not.toContain('"label":"prod"');
      }

      // Confirm tokenArrCh specifically reports hasSecret === true on GET /notifications/channels
      const chList = await apiJson<{ items: Array<{ id: string; hasSecret: boolean }> }>(
        '/api/v1/notifications/channels',
        { cookie },
      );
      const tokenRow = chList.json.data?.items.find((i) => i.id === tokenArrCh.json.data!.id);
      expect(tokenRow?.hasSecret).toBe(true);
    });
  });

  describe('8. Final Fix Wave regressions (C3, I1, I4, I8a, I8d, I8e, I9c, I10a, I10c)', () => {
    it('C3: merges provider config preserving masked/omitted keys, supports null clear, and rejects masked agent baseUrl', async () => {
      const db = createDb(env.DB);
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;

      // Create provider with baseUrl + masked url-field + sensitive config key + normal config key
      const createProv = await apiJson<{ id: string; config: Record<string, unknown> }>(
        '/api/v1/providers',
        {
          method: 'POST',
          cookie,
          body: {
            providerType: 'bt_probe',
            name: 'C3 Merge Provider',
            config: {
              baseUrl: 'https://probe.example.com/api',
              callbackUrl: 'https://cb.example.com/secret_hook_token_123',
              customHeaderSecret: 'my_real_header_secret_456',
              customPricing: { freeQuotaMonthly: 200, unitPrice: 0.05, currency: 'CNY' },
            },
          },
        },
      );
      expect(createProv.res.status).toBe(201);
      const provId = createProv.json.data!.id;
      expect(String(createProv.json.data?.config.callbackUrl)).toContain('****');
      expect(String(createProv.json.data?.config.customHeaderSecret)).toContain('****');

      // PATCH provider with masked values echoed back + unrelated field edit -> MUST NOT overwrite stored secrets with "****"!
      const patchProv = await apiJson<{ id: string }>(`/api/v1/providers/${provId}`, {
        method: 'PATCH',
        cookie,
        body: {
          name: 'C3 Renamed Provider',
          config: {
            callbackUrl: createProv.json.data!.config.callbackUrl,
            customHeaderSecret: createProv.json.data!.config.customHeaderSecret,
          },
        },
      });
      expect(patchProv.res.status).toBe(200);

      const storedAfterPatch = await db
        .select()
        .from(providerAccounts)
        .where(eq(providerAccounts.id, provId))
        .get();
      const parsedAfterPatch = JSON.parse(storedAfterPatch!.configJson) as Record<string, unknown>;
      expect(parsedAfterPatch.baseUrl).toBe('https://probe.example.com/api');
      expect(parsedAfterPatch.callbackUrl).toBe('https://cb.example.com/secret_hook_token_123');
      expect(parsedAfterPatch.customHeaderSecret).toBe('my_real_header_secret_456');
      expect(parsedAfterPatch.customPricing).toEqual({
        freeQuotaMonthly: 200,
        unitPrice: 0.05,
        currency: 'CNY',
      });

      // Passing null clears optional scalar baseUrl without touching other keys
      const clearUrl = await apiJson(`/api/v1/providers/${provId}`, {
        method: 'PATCH',
        cookie,
        body: { config: { baseUrl: null } },
      });
      expect(clearUrl.res.status).toBe(200);
      const storedAfterClear = await db
        .select()
        .from(providerAccounts)
        .where(eq(providerAccounts.id, provId))
        .get();
      const parsedAfterClear = JSON.parse(storedAfterClear!.configJson) as Record<string, unknown>;
      expect(parsedAfterClear.baseUrl).toBeUndefined();
      expect(parsedAfterClear.customHeaderSecret).toBe('my_real_header_secret_456');

      // Submitting a brand-new masked placeholder key returns 400 VALIDATION_ERROR
      const badNewMask = await apiJson(`/api/v1/providers/${provId}`, {
        method: 'PATCH',
        cookie,
        body: { config: { brandNewSecretField: '****' } },
      });
      expect(badNewMask.res.status).toBe(400);
      expect(badNewMask.json.error?.code).toBe('VALIDATION_ERROR');

      // Self-hosted agent: seed a legacy agent whose baseUrl gets masked by formatSafeBaseUrl,
      // verify GET masks it, PATCH rejects masked baseUrl with 400, and PATCH omitting baseUrl preserves it!
      const shProv = await apiJson<{ id: string }>('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: { providerType: 'self_hosted', name: 'C3 SH Fleet', config: {} },
      });
      expect(shProv.res.status).toBe(201);
      const shId = shProv.json.data!.id;
      const agentId = 'agent_c3_legacy';
      const nowMs = Date.now();
      await db.insert(selfHostedAgents).values({
        id: agentId,
        providerAccountId: shId,
        name: 'C3 Agent',
        baseUrl: 'https://agent.example.com/probe?token=agent_url_secret_999',
        secretEncrypted: await encryptSecret(
          env.APP_MASTER_KEY,
          'agent_hmac_secret_12345',
          `self_hosted_agents:${agentId}:secret`,
        ),
        probeGroup: 'cn_ct',
        supportsIpv6: 0,
        supportsIcmp: 1,
        supportsCustomSniTls: 1,
        enabled: 1,
        online: 1,
        createdAt: nowMs,
        updatedAt: nowMs,
      });

      const listAgents = await apiJson<{ items: Array<{ id: string; baseUrl: string }> }>(
        `/api/v1/providers/${shId}/agents`,
        { cookie },
      );
      expect(listAgents.res.status).toBe(200);
      const maskedAgentUrl = listAgents.json.data!.items[0]!.baseUrl;
      expect(maskedAgentUrl).toContain('****');

      const badAgentPatch = await apiJson(`/api/v1/providers/${shId}/agents/${agentId}`, {
        method: 'PATCH',
        cookie,
        body: { baseUrl: maskedAgentUrl },
      });
      expect(badAgentPatch.res.status).toBe(400);
      expect(badAgentPatch.json.error?.code).toBe('VALIDATION_ERROR');

      const goodAgentPatch = await apiJson(`/api/v1/providers/${shId}/agents/${agentId}`, {
        method: 'PATCH',
        cookie,
        body: { name: 'C3 Agent Renamed' },
      });
      expect(goodAgentPatch.res.status).toBe(200);

      const storedAgent = await db
        .select()
        .from(selfHostedAgents)
        .where(eq(selfHostedAgents.id, agentId))
        .get();
      expect(storedAgent?.name).toBe('C3 Agent Renamed');
      expect(storedAgent?.baseUrl).toBe('https://agent.example.com/probe?token=agent_url_secret_999');
    });

    it('I1: GET /api/v1/notifications/logs?status=suppressed matches both suppressed_cooldown and suppressed_quiet', async () => {
      const db = createDb(env.DB);
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;
      const nowMs = Date.now();

      await db.insert(notificationChannels).values({
        id: 'ch_i1_filter',
        name: 'I1 Filter Channel',
        channelType: 'webhook',
        enabled: 1,
        configEncrypted: await encryptSecret(
          env.APP_MASTER_KEY,
          JSON.stringify({ url: 'https://hooks.example.com/i1' }),
          'notification_channels:ch_i1_filter:config',
        ),
        createdAt: nowMs,
        updatedAt: nowMs,
      });

      await db.insert(notificationLogs).values([
        { id: 'nl_sent', channelId: 'ch_i1_filter', alertType: 'node_result', status: 'sent', attempts: 1, sentAt: nowMs },
        { id: 'nl_fail', channelId: 'ch_i1_filter', alertType: 'node_result', status: 'failed', attempts: 1, sentAt: nowMs + 1 },
        { id: 'nl_cd', channelId: 'ch_i1_filter', alertType: 'node_result', status: 'suppressed_cooldown', attempts: 0, sentAt: nowMs + 2 },
        { id: 'nl_qh', channelId: 'ch_i1_filter', alertType: 'node_result', status: 'suppressed_quiet', attempts: 0, sentAt: nowMs + 3 },
      ]);

      const grouped = await apiJson<{ items: Array<{ id: string; status: string }> }>(
        '/api/v1/notifications/logs?status=suppressed',
        { cookie },
      );
      expect(grouped.res.status).toBe(200);
      expect(grouped.json.data?.items.map((x) => x.id).sort()).toEqual(['nl_cd', 'nl_qh']);

      const quietOnly = await apiJson<{ items: Array<{ id: string; status: string }> }>(
        '/api/v1/notifications/logs?status=suppressed_quiet',
        { cookie },
      );
      expect(quietOnly.res.status).toBe(200);
      expect(quietOnly.json.data?.items.map((x) => x.id)).toEqual(['nl_qh']);
    });

    it('I4: GET /api/v1/nodes/:id reconciles newer manual check-now summary into currentState while keeping planStates untouched and preserving multi-plan scheduled rollup', async () => {
      const db = createDb(env.DB);
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;
      const t0 = Date.now() - 60_000;
      const tManual = t0 + 30_000;

      await db.insert(nodes).values([
        {
          id: 'node_i4',
          name: 'I4 Manual Obs Node',
          host: '203.0.113.44',
          port: 443,
          endpointKey: '203.0.113.44:443',
          identityKey: '203.0.113.44:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          sourceType: 'manual',
          createdAt: t0,
          updatedAt: t0,
        },
        {
          id: 'node_i4_multi',
          name: 'I4 Multi-Plan Node',
          host: '203.0.113.45',
          port: 443,
          endpointKey: '203.0.113.45:443',
          identityKey: '203.0.113.45:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          sourceType: 'manual',
          createdAt: t0,
          updatedAt: t0,
        },
      ]);

      await db.insert(checkPlans).values([
        {
          id: 'plan_i4_a',
          name: 'I4 Plan A',
          enabled: 1,
          targetSelectorJson: JSON.stringify({ mode: 'all' }),
          cronExpr: '0 * * * *',
          timezone: 'UTC',
          checkStrategy: 'full',
          stagesConfigJson: JSON.stringify({ primary: [], review: [] }),
          pollingConfigJson: JSON.stringify({}),
          thresholdsJson: JSON.stringify({}),
          createdAt: t0 - 10_000,
          updatedAt: t0 - 10_000,
        },
        {
          id: 'plan_i4_b',
          name: 'I4 Plan B',
          enabled: 1,
          targetSelectorJson: JSON.stringify({ mode: 'all' }),
          cronExpr: '0 * * * *',
          timezone: 'UTC',
          checkStrategy: 'full',
          stagesConfigJson: JSON.stringify({ primary: [], review: [] }),
          pollingConfigJson: JSON.stringify({}),
          thresholdsJson: JSON.stringify({}),
          createdAt: t0 - 10_000,
          updatedAt: t0 - 10_000,
        },
      ]);

      await db.insert(checkBatches).values([
        {
          id: 'batch_i4_sched',
          planId: 'plan_i4_a',
          triggerType: 'schedule',
          mutateHysteresis: 1,
          scheduledForUtc: t0,
          status: 'completed',
          ruleVersion: 'v1',
          snapshotJson: '{}',
          totalTasks: 1,
          completedTasks: 1,
          failedTasks: 0,
          deadlineAt: t0 + 180_000,
          startedAt: t0,
          finishedAt: t0 + 1000,
        },
        {
          id: 'batch_i4_manual',
          planId: 'plan_i4_a',
          triggerType: 'manual_node',
          mutateHysteresis: 0,
          scheduledForUtc: tManual,
          status: 'completed',
          ruleVersion: 'v2.0',
          snapshotJson: '{}',
          totalTasks: 1,
          completedTasks: 1,
          failedTasks: 0,
          deadlineAt: tManual + 180_000,
          startedAt: tManual,
          finishedAt: tManual + 1000,
        },
        {
          id: 'batch_i4_sched_b',
          planId: 'plan_i4_b',
          triggerType: 'schedule',
          mutateHysteresis: 1,
          scheduledForUtc: tManual,
          status: 'completed',
          ruleVersion: 'v2.0',
          snapshotJson: '{}',
          totalTasks: 1,
          completedTasks: 1,
          failedTasks: 0,
          deadlineAt: tManual + 180_000,
          startedAt: tManual,
          finishedAt: tManual + 1000,
        },
      ]);

      // Legacy pre-patch state: node_current_states still holds older scheduled result
      await db.insert(nodePlanStates).values({
        nodeId: 'node_i4',
        planId: 'plan_i4_a',
        status: 'endpoint_unreachable',
        rawCandidateStatus: 'endpoint_unreachable',
        consecutiveAbnormalRounds: 2,
        consecutiveHealthyRounds: 0,
        lastBatchId: 'batch_i4_sched',
        lastCheckedAt: t0,
      });
      await db.insert(nodeCurrentStates).values([
        {
          nodeId: 'node_i4',
          status: 'endpoint_unreachable',
          sourcePlanId: 'plan_i4_a',
          lastBatchId: 'batch_i4_sched',
          lastCheckedAt: t0,
          ruleVersion: 'v1',
          explanationText: 'Scheduled check failed',
        },
        {
          // Multi-plan node: plan_i4_a rolled up as worst-case gfw_blocked at t0,
          // even though plan_i4_b later reported healthy at tManual
          nodeId: 'node_i4_multi',
          status: 'gfw_blocked',
          gfwBlockScope: 'ip_blocked',
          sourcePlanId: 'plan_i4_a',
          lastBatchId: 'batch_i4_sched',
          lastCheckedAt: t0,
          ruleVersion: 'v2.0',
          explanationText: 'Plan A detected IP block',
        },
      ]);

      await db.insert(nodeBatchSummaries).values([
        {
          id: 'nbs_i4_sched',
          batchId: 'batch_i4_sched',
          planId: 'plan_i4_a',
          nodeId: 'node_i4',
          status: 'endpoint_unreachable',
          ruleVersion: 'v1',
          explanationText: 'Scheduled failed',
          createdAt: t0,
        },
        {
          id: 'nbs_i4_manual',
          batchId: 'batch_i4_manual',
          planId: 'plan_i4_a',
          nodeId: 'node_i4',
          status: 'gfw_blocked',
          gfwBlockScope: 'port_blocked',
          remediationHint: '端口被墙，请更换端口',
          ruleVersion: 'v2.0',
          explanationText: 'Manual check-now detected GFW block',
          createdAt: tManual,
        },
        {
          id: 'nbs_i4_multi_sched_b',
          batchId: 'batch_i4_sched_b',
          planId: 'plan_i4_b',
          nodeId: 'node_i4_multi',
          status: 'healthy',
          ruleVersion: 'v2.0',
          explanationText: 'Plan B healthy',
          createdAt: tManual,
        },
      ]);

      await db.insert(probeObservations).values([
        {
          id: 'obs_i4_sched',
          batchId: 'batch_i4_sched',
          taskId: 'task_i4_sched',
          targetKey: '203.0.113.44:443',
          providerAccountId: 'prov_i4',
          providerType: 'globalping',
          checkType: 'tcping',
          probeCode: 'gp_old',
          probeGroup: 'cn_ct',
          success: 0,
          errorClass: 'target_unreachable',
          observedAt: t0,
        },
        {
          id: 'obs_i4_manual',
          batchId: 'batch_i4_manual',
          taskId: 'task_i4_manual',
          targetKey: '203.0.113.44:443',
          providerAccountId: 'prov_i4',
          providerType: 'globalping',
          checkType: 'tcping',
          probeCode: 'gp_fresh_manual',
          probeGroup: 'cn_ct',
          success: 0,
          errorClass: 'target_unreachable',
          observedAt: tManual,
        },
      ]);

      const detail = await apiJson<{
        currentState: {
          status: string;
          gfwBlockScope: string;
          remediationHint: string | null;
          lastBatchId: string;
          lastCheckedAt: number | null;
          explanationText: string | null;
        } | null;
        planStates: Array<{ planId: string; status: string; consecutiveAbnormalRounds: number }>;
        latestObservations: Array<{ id: string; batchId: string; probeCode: string }>;
      }>('/api/v1/nodes/node_i4', { cookie });

      expect(detail.res.status).toBe(200);
      // Top currentState MUST reconcile with the newer manual summary so header & history match!
      expect(detail.json.data?.currentState?.status).toBe('gfw_blocked');
      expect(detail.json.data?.currentState?.gfwBlockScope).toBe('port_blocked');
      expect(detail.json.data?.currentState?.remediationHint).toBe('端口被墙，请更换端口');
      expect(detail.json.data?.currentState?.lastBatchId).toBe('batch_i4_manual');
      expect(detail.json.data?.currentState?.lastCheckedAt).toBe(tManual);
      expect(detail.json.data?.currentState?.explanationText).toBe(
        'Manual check-now detected GFW block',
      );
      // Plan hysteresis state stays completely isolated!
      expect(detail.json.data?.planStates[0]).toMatchObject({
        planId: 'plan_i4_a',
        status: 'endpoint_unreachable',
        consecutiveAbnormalRounds: 2,
      });
      // Latest observations come from the newer manual check-now batch!
      expect(detail.json.data?.latestObservations).toHaveLength(1);
      expect(detail.json.data?.latestObservations[0]).toMatchObject({
        id: 'obs_i4_manual',
        batchId: 'batch_i4_manual',
        probeCode: 'gp_fresh_manual',
      });

      // Multi-plan safety: scheduled summary from healthy plan B MUST NOT override rolled-up gfw_blocked from plan A!
      const multiDetail = await apiJson<{
        currentState: { status: string; lastBatchId: string; sourcePlanId: string | null } | null;
      }>('/api/v1/nodes/node_i4_multi', { cookie });
      expect(multiDetail.res.status).toBe(200);
      expect(multiDetail.json.data?.currentState?.status).toBe('gfw_blocked');
      expect(multiDetail.json.data?.currentState?.lastBatchId).toBe('batch_i4_sched');
      expect(multiDetail.json.data?.currentState?.sourcePlanId).toBe('plan_i4_a');
    });

    it('I8a & I8d: rejects over-nested config depth, trims cf_access allowedEmails, and atomically revokes sessions on password change', async () => {
      const db = createDb(env.DB);
      const login1 = await loginAsAdmin();
      const login2 = await loginAsAdmin();

      // I8a: depth > MAX_WALK_DEPTH (20) MUST reject with 400 VALIDATION_ERROR instead of silently bypassing SSRF check
      let nested: Record<string, unknown> = { url: 'http://127.0.0.1/ssrf' };
      for (let i = 0; i < 25; i++) {
        nested = { wrap: nested };
      }
      const deepRes = await apiJson('/api/v1/notifications/channels', {
        method: 'POST',
        cookie: login1.cookiePair,
        body: {
          name: 'Deep Nested',
          channelType: 'webhook',
          config: { url: 'https://hooks.example.com/ok', extra: nested },
        },
      });
      expect(deepRes.res.status).toBe(400);
      expect(deepRes.json.error?.code).toBe('VALIDATION_ERROR');

      // I8a: loadCfAccessSetting trims allowedEmails
      await db
        .insert(appSettings)
        .values({
          key: 'cf_access',
          valueJson: JSON.stringify({
            mode: 'off',
            teamDomain: 'team.cloudflareaccess.com',
            aud: 'aud-1',
            allowedEmails: ['  ops@example.com  ', '   ', '\tadmin@example.com\n'],
          }),
          updatedAt: Date.now(),
        })
        .onConflictDoUpdate({
          target: appSettings.key,
          set: {
            valueJson: JSON.stringify({
              mode: 'off',
              teamDomain: 'team.cloudflareaccess.com',
              aud: 'aud-1',
              allowedEmails: ['  ops@example.com  ', '   ', '\tadmin@example.com\n'],
            }),
            updatedAt: Date.now(),
          },
        });
      const loadedAccess = await loadCfAccessSetting(db);
      expect(loadedAccess.allowedEmails).toEqual(['ops@example.com', 'admin@example.com']);

      // I8d: password change atomically updates password and revokes ALL active sessions
      const newPw = 'BrandNewStrongPass!2026';
      const changeRes = await apiJson('/api/v1/auth/password', {
        method: 'POST',
        cookie: login1.cookiePair,
        body: {
          currentPassword: env.INIT_ADMIN_PASSWORD,
          newPassword: newPw,
        },
      });
      expect(changeRes.res.status).toBe(200);

      // Both prior sessions must be revoked
      const me1 = await apiJson('/api/v1/auth/me', { cookie: login1.cookiePair });
      const me2 = await apiJson('/api/v1/auth/me', { cookie: login2.cookiePair });
      expect(me1.res.status).toBe(401);
      expect(me2.res.status).toBe(401);

      // New password logs in cleanly
      const relogin = await loginAsAdmin({ password: newPw });
      expect(relogin.res.status).toBe(200);
    });

    it('I8e: backup/import pre-validates plans & settings BEFORE any D1 write and batches multi-node inserts', async () => {
      const db = createDb(env.DB);
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;

      // Attempt import with valid runtime + nodes BUT invalid plan cronExpr -> MUST fail 400 with ZERO D1 mutations!
      const badImport = await apiJson('/api/v1/settings/backup/import', {
        method: 'POST',
        cookie,
        body: {
          version: '1.0',
          settings: {
            runtime: { defaultChunkSize: 10 },
            cost_model: { cfPlan: 'paid' },
          },
          nodes: [
            { name: 'ShouldNotInsert', host: '203.0.113.200', port: 443 },
          ],
          plans: [
            { name: 'Broken Plan', cronExpr: 'not a valid cron', timezone: 'Asia/Shanghai' },
          ],
        },
      });
      expect(badImport.res.status).toBe(400);
      expect(badImport.json.error?.code).toBe('INVALID_CRON');

      const runtimeAfterBad = await db
        .select()
        .from(appSettings)
        .where(eq(appSettings.key, 'runtime'))
        .get();
      expect(runtimeAfterBad).toBeUndefined();
      const nodesAfterBad = await db.select().from(nodes).all();
      expect(nodesAfterBad).toHaveLength(0);

      // Valid multi-node + plan import succeeds cleanly via batched inserts
      const goodImport = await apiJson<{
        imported: { nodesAdded: number; plansUpserted: number; settings: string[] };
      }>(
        '/api/v1/settings/backup/import',
        {
          method: 'POST',
          cookie,
          body: {
            version: '1.0',
            settings: {
              runtime: { defaultChunkSize: 12 },
            },
            nodes: Array.from({ length: 12 }, (_, idx) => ({
              name: `BatchNode-${idx + 1}`,
              host: `203.0.113.${10 + idx}`,
              port: 443,
            })),
            plans: [
              { name: 'Imported Valid Plan', cronExpr: '*/15 * * * *', timezone: 'Asia/Shanghai' },
            ],
          },
        },
      );
      expect(goodImport.res.status).toBe(200);
      expect(goodImport.json.data?.imported.nodesAdded).toBe(12);
      expect(goodImport.json.data?.imported.plansUpserted).toBe(1);
      expect(await db.select().from(nodes).all()).toHaveLength(12);
    });

    it('I9c: provider test auto-resumes quota_exhausted, redacts ProviderError, blocks unsafe stored baseUrl; DLQ dismiss is atomic', async () => {
      const db = createDb(env.DB);
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;
      const nowMs = Date.now();
      const app = createApiApp();

      // 1. Auto-resume quota_exhausted on positive remainingCredits > 0 + redact error secret
      const secretKey = 'bt_live_test_secret_987654321';
      await db.insert(providerAccounts).values([
        {
          id: 'prov_i9c_resume',
          providerType: 'bt_probe',
          name: 'Quota Exhausted BT',
          enabled: 1,
          priority: 10,
          credentialsEncrypted: await encryptSecret(
            env.APP_MASTER_KEY,
            JSON.stringify({ apiKey: secretKey }),
            'provider_accounts:prov_i9c_resume:credentials',
          ),
          configJson: '{}',
          capabilitiesJson: '{}',
          pauseReason: 'quota_exhausted',
          pausedUntil: null,
          consecutiveApiErrors: 3,
          createdAt: nowMs,
          updatedAt: nowMs,
        },
        {
          id: 'prov_i9c_ssrf',
          providerType: 'bt_probe',
          name: 'Legacy Unsafe URL BT',
          enabled: 1,
          priority: 10,
          credentialsEncrypted: await encryptSecret(
            env.APP_MASTER_KEY,
            JSON.stringify({ apiKey: 'bt_ssrf_key' }),
            'provider_accounts:prov_i9c_ssrf:credentials',
          ),
          configJson: JSON.stringify({ baseUrl: 'http://127.0.0.1:8080/api' }),
          capabilitiesJson: '{}',
          createdAt: nowMs,
          updatedAt: nowMs,
        },
      ]);

      const originalFetch = globalThis.fetch;
      let fetchCount = 0;
      try {
        // 1a. Stored SSRF baseUrl is blocked BEFORE any outbound fetch
        globalThis.fetch = (async () => {
          fetchCount++;
          return new Response('{}', { status: 200 });
        }) as typeof fetch;

        const ssrfTestRes = await app.fetch(
          new Request(`${ORIGIN}/api/v1/providers/prov_i9c_ssrf/test`, {
            method: 'POST',
            headers: { Cookie: cookie, 'X-NC-CSRF': '1', Origin: ORIGIN },
          }),
          env,
        );
        expect(ssrfTestRes.status).toBe(400);
        expect(fetchCount).toBe(0);

        // 1b. ProviderError message containing secret is redacted (returns 502)
        globalThis.fetch = (async () =>
          new Response(`Upstream error with bearer=${secretKey}`, { status: 500 })) as typeof fetch;
        const errTestRes = await app.fetch(
          new Request(`${ORIGIN}/api/v1/providers/prov_i9c_resume/test`, {
            method: 'POST',
            headers: { Cookie: cookie, 'X-NC-CSRF': '1', Origin: ORIGIN },
          }),
          env,
        );
        const errText = await errTestRes.text();
        expect(errTestRes.status).toBe(502);
        expect(errText).not.toContain(secretKey);

        // 1c. Positive remainingCredits > 0 auto-resumes quota_exhausted!
        globalThis.fetch = (async () =>
          new Response(
            JSON.stringify({ code: 0, msg: 'ok', data: { remaining: 500, total: 1000 } }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          )) as typeof fetch;
        const okTestRes = await app.fetch(
          new Request(`${ORIGIN}/api/v1/providers/prov_i9c_resume/test`, {
            method: 'POST',
            headers: { Cookie: cookie, 'X-NC-CSRF': '1', Origin: ORIGIN },
          }),
          env,
        );
        expect(okTestRes.status).toBe(200);
        const resumedRow = await db
          .select()
          .from(providerAccounts)
          .where(eq(providerAccounts.id, 'prov_i9c_resume'))
          .get();
        expect(resumedRow?.pauseReason).toBeNull();
        expect(resumedRow?.pausedUntil).toBeNull();
        expect(resumedRow?.consecutiveApiErrors).toBe(0);
      } finally {
        globalThis.fetch = originalFetch;
      }

      // 2. Atomic DLQ dismiss: first dismiss -> 200, second dismiss -> 409
      await db.insert(dlqMessages).values({
        id: 'dlq_i9c_1',
        messageType: 'queue_submit_chunk',
        payloadJson: '{}',
        errorSummary: 'boom',
        status: 'pending',
        receivedAt: nowMs,
      });

      const d1 = await apiJson('/api/v1/dlq/dlq_i9c_1/dismiss', { method: 'POST', cookie });
      expect(d1.res.status).toBe(200);
      const d2 = await apiJson('/api/v1/dlq/dlq_i9c_1/dismiss', { method: 'POST', cookie });
      expect(d2.res.status).toBe(409);
    });

    it('I10a & I10c: estimateCronRunsPerDay supports 0-ranges and JAN-DEC/SUN-SAT aliases; buildLiveCostEstimateInput reads nested customPricing', async () => {
      const db = createDb(env.DB);
      const nowMs = Date.now();

      // I10a: '0' is not treated as falsy, and SUN / JAN-MAR / MON-FRI aliases parse accurately
      expect(estimateCronRunsPerDay('0 0-0 * * *')).toBe(1);
      expect(estimateCronRunsPerDay('0 0-0 * * SUN')).toBeCloseTo(1 / 7, 2);
      expect(estimateCronRunsPerDay('0 0 * JAN-MAR MON-FRI')).toBeCloseTo((5 / 7) * (3 / 12), 2);

      // I10c: nested config.customPricing is read by buildLiveCostEstimateInput
      await db.insert(nodes).values({
        id: 'node_i10c',
        name: 'I10c Node',
        host: '203.0.113.101',
        port: 443,
        endpointKey: '203.0.113.101:443',
        identityKey: '203.0.113.101:443||tcp',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        sourceType: 'manual',
        createdAt: nowMs,
        updatedAt: nowMs,
      });
      await db.insert(providerAccounts).values({
        id: 'prov_i10c',
        providerType: 'bt_probe',
        name: 'Custom Pricing BT',
        enabled: 1,
        priority: 10,
        configJson: JSON.stringify({
          customPricing: {
            freeQuotaMonthly: 750,
            unitPrice: 0.02,
            currency: 'USD',
          },
        }),
        capabilitiesJson: '{}',
        createdAt: nowMs,
        updatedAt: nowMs,
      });
      await db.insert(checkPlans).values({
        id: 'plan_i10c',
        name: 'I10c Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '0 * * * *',
        timezone: 'UTC',
        stagesConfigJson: JSON.stringify({
          primary: [
            {
              providerAccountId: 'prov_i10c',
              checkTypes: ['tcping'],
              probeSelection: { groups: ['cn_ct'], limitPerGroup: 1 },
            },
          ],
          review: [],
        }),
        pollingConfigJson: '{}',
        thresholdsJson: '{}',
        createdAt: nowMs,
        updatedAt: nowMs,
      });

      const costInput = await buildLiveCostEstimateInput(db);
      expect(costInput.plans ?? []).toHaveLength(1);
      expect(costInput.plans?.[0]?.primaryProviders?.[0]).toMatchObject({
        type: 'bt_probe',
        freeQuotaMonthly: 750,
        unitPrice: 0.02,
        currency: 'USD',
      });
    });

    it('normalizes legacy/partial evidenceSummaryJson on GET /api/v1/nodes/:id and supports POST /api/v1/nodes/check-now batch manual probe', async () => {
      const db = createDb(env.DB);
      const { cookiePair: cookie } = await loginAsAdmin();
      const nowMs = Date.now();

      await db.insert(nodes).values([
        {
          id: 'node_leg_1',
          name: 'Legacy Node 1',
          host: '203.0.113.201',
          port: 443,
          endpointKey: '203.0.113.201:443',
          identityKey: '203.0.113.201:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          sourceType: 'manual',
          createdAt: nowMs,
          updatedAt: nowMs,
        },
        {
          id: 'node_leg_2',
          name: 'Legacy Node 2',
          host: '203.0.113.202',
          port: 443,
          endpointKey: '203.0.113.202:443',
          identityKey: '203.0.113.202:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          sourceType: 'manual',
          createdAt: nowMs,
          updatedAt: nowMs,
        },
      ]);

      // Simulate legacy D1 row written by an older version with missing nested objects/arrays
      await db.insert(nodeCurrentStates).values({
        nodeId: 'node_leg_1',
        status: 'healthy',
        ruleVersion: 'v1.0',
        explanationText: '【正常】TCP 总成功率 100% (2/2)，平均延迟 129.3ms。',
        evidenceSummaryJson: JSON.stringify({
          cnTcpSuccessRate: 100,
          validTcpProbes: 2,
          successTcpProbes: 2,
          avgRttMs: 129.3,
        }),
        lastCheckedAt: nowMs,
      });

      const detailRes = await apiJson<{
        currentState: {
          evidenceSummary: {
            cnTcpSuccessRatePct: number | null;
            validTcpCount: number;
            successTcpCount: number;
            avgRttMs: number | null;
            groups: Record<string, unknown>;
            discardedControlGroups: unknown[];
            diagnostics: {
              icmpPing: { total: number; success: number; failed: number };
              dns: { total: number; success: number; failed: number };
              tlsSni: { total: number; success: number; failed: number };
            };
            dualStack: { ipv4: unknown; ipv6: unknown; anomaly: unknown };
            diagnosticWarnings: unknown[];
          } | null;
        } | null;
      }>('/api/v1/nodes/node_leg_1', { cookie });

      expect(detailRes.res.status).toBe(200);
      expect(detailRes.json.data?.currentState?.evidenceSummary).toMatchObject({
        cnTcpSuccessRatePct: 100,
        validTcpCount: 2,
        successTcpCount: 2,
        avgRttMs: 129.3,
        groups: {},
        discardedControlGroups: [],
        diagnostics: {
          icmpPing: { total: 0, success: 0, failed: 0 },
          dns: { total: 0, success: 0, failed: 0 },
          tlsSni: { total: 0, success: 0, failed: 0 },
        },
        dualStack: { ipv4: null, ipv6: null, anomaly: null },
        diagnosticWarnings: [],
      });

      // Seed an enabled provider so manual batch check-now can build tasks
      await db.insert(providerAccounts).values({
        id: 'prov_batch_manual_gp',
        providerType: 'globalping',
        name: 'GP Manual Batch',
        enabled: 1,
        priority: 10,
        configJson: '{}',
        capabilitiesJson: '{}',
        createdAt: nowMs,
        updatedAt: nowMs,
      });

      const batchCheckRes = await apiJson<{
        batchId: string;
        nodeIds: string[];
        nodeCount: number;
      }>('/api/v1/nodes/check-now', {
        method: 'POST',
        cookie,
        body: {
          nodeIds: ['node_leg_1', 'node_leg_2'],
          mutateHysteresis: false,
          sendNotifications: false,
        },
      });
      expect(batchCheckRes.res.status).toBe(202);
      expect(batchCheckRes.json.data?.nodeCount).toBe(2);
      expect(batchCheckRes.json.data?.nodeIds).toEqual(['node_leg_1', 'node_leg_2']);
      const batchId = batchCheckRes.json.data?.batchId;
      expect(batchId).toBeTruthy();

      const batchDetail = await apiJson<{
        batch: { triggerType: string; mutateHysteresis: boolean; sendNotifications: boolean };
        snapshot: { nodes: Array<{ id: string }> };
      }>(`/api/v1/batches/${batchId}`, { cookie });
      expect(batchDetail.res.status).toBe(200);
      expect(batchDetail.json.data?.batch.triggerType).toBe('manual_node');
      expect(batchDetail.json.data?.batch.mutateHysteresis).toBe(false);
      expect(batchDetail.json.data?.snapshot.nodes.map((n) => n.id)).toEqual([
        'node_leg_1',
        'node_leg_2',
      ]);
    });

    it('validates and persists bt_probe config.selectedNodeIds unmasked and auto-resumes circuit_open on POST /providers/:id/test', async () => {
      const db = createDb(env.DB);
      const { cookiePair: cookie } = await loginAsAdmin();
      const nowMs = Date.now();

      // 1. Invalid non-numeric selectedNodeIds rejected with 400
      const badCreate = await apiJson('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: {
          providerType: 'bt_probe',
          name: 'Bad BT Nodes',
          enabled: true,
          priority: 20,
          credentials: { apiKey: 'tbt_valid_secret_123' },
          config: { selectedNodeIds: ['not_a_number'] },
        },
      });
      expect(badCreate.res.status).toBe(400);

      // 2. Valid selectedNodeIds created, deduplicated, and returned unmasked
      const created = await apiJson<{
        id: string;
        config: { selectedNodeIds?: string[] };
      }>('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: {
          providerType: 'bt_probe',
          name: 'BT City Selector Test',
          enabled: true,
          priority: 20,
          credentials: { apiKey: 'tbt_valid_secret_123' },
          config: { selectedNodeIds: ['101805', '1', '101805', '-840'] },
        },
      });
      expect(created.res.status).toBe(201);
      expect(created.json.data?.config.selectedNodeIds).toEqual(['101805', '1', '-840']);
      const provId = created.json.data!.id;

      // 3. PATCH updates selectedNodeIds and clearing to [] works
      const patched = await apiJson<{ config: { selectedNodeIds?: string[] } }>(
        `/api/v1/providers/${provId}`,
        {
          method: 'PATCH',
          cookie,
          body: { config: { selectedNodeIds: ['7', '101805'] } },
        },
      );
      expect(patched.res.status).toBe(200);
      expect(patched.json.data?.config.selectedNodeIds).toEqual(['7', '101805']);

      const cleared = await apiJson<{ config: { selectedNodeIds?: string[] } }>(
        `/api/v1/providers/${provId}`,
        {
          method: 'PATCH',
          cookie,
          body: { config: { selectedNodeIds: [] } },
        },
      );
      expect(cleared.res.status).toBe(200);
      expect(cleared.json.data?.config.selectedNodeIds).toEqual([]);

      // 4. Simulate pre-fix circuit_open + stale capabilitiesJson in D1, then POST /:id/test
      await db
        .update(providerAccounts)
        .set({
          pauseReason: 'circuit_open',
          pausedUntil: nowMs + 600_000,
          consecutiveApiErrors: 5,
          capabilitiesJson: JSON.stringify({
            returnsConnectedIp: false,
            supportsIdempotencyKey: false,
          }),
        })
        .where(eq(providerAccounts.id, provId));

      const origFetch = globalThis.fetch;
      globalThis.fetch = (async (input: RequestInfo | URL) => {
        const url = new URL(String(input));
        if (url.pathname.endsWith('/balance')) {
          return new Response(
            JSON.stringify({ status: 0, msg: '获取成功', available_credits: 500, frozen_credits: 0 }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        return new Response('{}', { status: 404 });
      }) as typeof fetch;

      try {
        const testRes = await apiJson<{
          ok: boolean;
          autoResumed?: boolean;
          capabilities?: { returnsConnectedIp?: boolean; supportsIdempotencyKey?: boolean };
        }>(`/api/v1/providers/${provId}/test`, {
          method: 'POST',
          cookie,
        });
        expect(testRes.res.status).toBe(200);
        expect(testRes.json.data?.ok).toBe(true);
        expect(testRes.json.data?.autoResumed).toBe(true);
        expect(testRes.json.data?.capabilities?.returnsConnectedIp).toBe(true);
        expect(testRes.json.data?.capabilities?.supportsIdempotencyKey).toBe(true);

        const listRes = await apiJson<{
          items: Array<{
            id: string;
            pauseReason: string | null;
            consecutiveApiErrors: number;
            capabilities: { returnsConnectedIp?: boolean; supportsIdempotencyKey?: boolean };
          }>;
        }>('/api/v1/providers', { cookie });
        const refreshed = listRes.json.data?.items.find((p) => p.id === provId);
        expect(refreshed?.pauseReason).toBeNull();
        expect(refreshed?.consecutiveApiErrors).toBe(0);
        expect(refreshed?.capabilities.returnsConnectedIp).toBe(true);
        expect(refreshed?.capabilities.supportsIdempotencyKey).toBe(true);
      } finally {
        globalThis.fetch = origFetch;
      }
    });

    it('clears stale pauseReason when PATCH updates credentials/config/budget or sync-probes succeeds, and includes providerName/providerType on batch detail tasks', async () => {
      const db = createDb(env.DB);
      const { cookiePair: cookie } = await loginAsAdmin();
      const nowMs = Date.now();

      const created = await apiJson<{ id: string }>('/api/v1/providers', {
        method: 'POST',
        cookie,
        body: {
          providerType: 'bt_probe',
          name: 'BT Auto-Resume Guard',
          enabled: true,
          priority: 50,
          credentials: { apiKey: 'tbt_old_key_1' },
          config: { selectedNodeIds: ['10', '67'] },
          dailyBudgetCredits: 10,
        },
      });
      expect(created.res.status).toBe(201);
      const provId = created.json.data!.id;

      // 1. Stale quota_exhausted cleared when PATCH updates credentials
      await db
        .update(providerAccounts)
        .set({ pauseReason: 'quota_exhausted', pausedUntil: null, consecutiveApiErrors: 5 })
        .where(eq(providerAccounts.id, provId));

      const patchedCreds = await apiJson<{ pauseReason: string | null; consecutiveApiErrors: number }>(
        `/api/v1/providers/${provId}`,
        {
          method: 'PATCH',
          cookie,
          body: { credentials: { apiKey: 'tbt_new_valid_key_2' } },
        },
      );
      expect(patchedCreds.res.status).toBe(200);
      expect(patchedCreds.json.data?.pauseReason).toBeNull();
      expect(patchedCreds.json.data?.consecutiveApiErrors).toBe(0);

      // 2. Stale circuit_open cleared when PATCH updates config (e.g. selectedNodeIds / baseUrl)
      await db
        .update(providerAccounts)
        .set({
          pauseReason: 'circuit_open',
          pausedUntil: nowMs + 600_000,
          consecutiveApiErrors: 5,
        })
        .where(eq(providerAccounts.id, provId));

      const patchedConfig = await apiJson<{ pauseReason: string | null; consecutiveApiErrors: number }>(
        `/api/v1/providers/${provId}`,
        {
          method: 'PATCH',
          cookie,
          body: { config: { selectedNodeIds: ['10', '11', '12', '67', '68', '69'] } },
        },
      );
      expect(patchedConfig.res.status).toBe(200);
      expect(patchedConfig.json.data?.pauseReason).toBeNull();
      expect(patchedConfig.json.data?.consecutiveApiErrors).toBe(0);

      // 3. Stale daily_budget cleared when PATCH raises/removes dailyBudgetCredits above usedTodayCredits
      await db
        .update(providerAccounts)
        .set({
          pauseReason: 'daily_budget',
          pausedUntil: nowMs + 3_600_000,
          usedTodayCredits: 10,
          dailyBudgetCredits: 10,
        })
        .where(eq(providerAccounts.id, provId));

      const patchedBudget = await apiJson<{ pauseReason: string | null; pausedUntil: number | null }>(
        `/api/v1/providers/${provId}`,
        {
          method: 'PATCH',
          cookie,
          body: { dailyBudgetCredits: 500 },
        },
      );
      expect(patchedBudget.res.status).toBe(200);
      expect(patchedBudget.json.data?.pauseReason).toBeNull();
      expect(patchedBudget.json.data?.pausedUntil).toBeNull();

      // 4. Stale circuit_open cleared when POST /:id/sync-probes succeeds against upstream
      await db
        .update(providerAccounts)
        .set({
          pauseReason: 'circuit_open',
          pausedUntil: nowMs + 600_000,
          consecutiveApiErrors: 5,
        })
        .where(eq(providerAccounts.id, provId));

      const origFetch = globalThis.fetch;
      globalThis.fetch = (async () =>
        new Response(
          JSON.stringify({
            status: 0,
            msg: 'ok',
            list: [{ id: 10, node_name: '山西', isp_name: '电信', isp_code: 2 }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        )) as typeof fetch;

      try {
        const syncRes = await apiJson<{ syncedCount: number }>(
          `/api/v1/providers/${provId}/sync-probes`,
          { method: 'POST', cookie },
        );
        expect(syncRes.res.status).toBe(200);
        expect(syncRes.json.data?.syncedCount).toBeGreaterThanOrEqual(1);

        const afterSync = await db
          .select()
          .from(providerAccounts)
          .where(eq(providerAccounts.id, provId))
          .get();
        expect(afterSync?.pauseReason).toBeNull();
        expect(afterSync?.consecutiveApiErrors).toBe(0);
      } finally {
        globalThis.fetch = origFetch;
      }

      // 5. Batch detail tasks expose providerName and providerType
      const nodeRes = await apiJson<{ id: string }>('/api/v1/nodes', {
        method: 'POST',
        cookie,
        body: { name: 'BT Task Meta Node', host: 'bt-meta.example.com', port: 443 },
      });
      const btMetaNow = Date.now();
      await db
        .update(nodes)
        .set({
          detectedIpProtocol: 'ipv4',
          ipProtocolSource: 'dns_a_only',
          dnsCheckedAt: btMetaNow,
          dnsTtlExpiresAt: btMetaNow + 86_400_000 * 365,
        })
        .where(eq(nodes.id, nodeRes.json.data!.id));
      const checkRes = await apiJson<{ batchId: string }>('/api/v1/nodes/check-now', {
        method: 'POST',
        cookie,
        body: { nodeIds: [nodeRes.json.data!.id], mutateHysteresis: false, sendNotifications: false },
      });
      expect(checkRes.res.status).toBe(202);
      const batchRes = await apiJson<{
        tasks: Array<{ providerAccountId: string; providerName?: string | null; providerType?: string | null }>;
      }>(`/api/v1/batches/${checkRes.json.data!.batchId}`, { cookie });
      expect(batchRes.res.status).toBe(200);
      const btTask = batchRes.json.data?.tasks.find((t) => t.providerAccountId === provId);
      expect(btTask?.providerName).toBe('BT Auto-Resume Guard');
      expect(btTask?.providerType).toBe('bt_probe');
    });

    it('V0.2.1 Task 6: builds Dashboard nodeLatencyMatrix (enabled+active only, dual-stack degraded cell, GFW scope masking), refreshes DNS single & batch, preserves PATCH overrides, and returns aux: observations', async () => {
      const db = createDb(env.DB);
      const { cookiePair: cookie } = await loginAsAdmin();
      const nowMs = Date.now();

      // 1. Seed active enabled nodes (dual-stack partial degraded, IPv6 GFW port-blocked, healthy unchecked)
      //    plus disabled & removed_from_source nodes that MUST be excluded from nodeLatencyMatrix.
      await db.insert(nodes).values([
        {
          id: 'node_m_dual',
          name: 'SG-Dual',
          host: 'sg-dual.example.com',
          port: 443,
          endpointKey: 'sg-dual.example.com:443',
          identityKey: 'sg-dual.example.com:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: JSON.stringify(['sg', 'dual']),
          groupName: 'SG',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'dual_stack',
          ipProtocolSource: 'dns_dual_stack',
          dnsResolvedIpv4Json: JSON.stringify(['203.0.113.10']),
          dnsResolvedIpv6Json: JSON.stringify(['2001:db8::10']),
          createdAt: nowMs,
          updatedAt: nowMs,
        },
        {
          id: 'node_m_gfw',
          name: 'JP-V6-01',
          host: '2001:db8::99',
          port: 443,
          endpointKey: '[2001:db8::99]:443',
          identityKey: '[2001:db8::99]:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: JSON.stringify(['jp']),
          groupName: 'JP',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'ipv6',
          ipProtocolSource: 'literal',
          dnsResolvedIpv6Json: JSON.stringify(['2001:db8::99']),
          createdAt: nowMs,
          updatedAt: nowMs,
        },
        {
          id: 'node_m_unchecked',
          name: 'US-New',
          host: '203.0.113.55',
          port: 443,
          endpointKey: '203.0.113.55:443',
          identityKey: '203.0.113.55:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'ipv4',
          ipProtocolSource: 'literal',
          createdAt: nowMs,
          updatedAt: nowMs,
        },
      ]);
      await db.insert(nodes).values([
        {
          id: 'node_m_disabled',
          name: 'Disabled-Node',
          host: '203.0.113.56',
          port: 443,
          endpointKey: '203.0.113.56:443',
          identityKey: '203.0.113.56:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 0,
          detectedIpProtocol: 'ipv4',
          ipProtocolSource: 'literal',
          createdAt: nowMs,
          updatedAt: nowMs,
        },
        {
          id: 'node_m_removed',
          name: 'Removed-Node',
          host: '203.0.113.57',
          port: 443,
          endpointKey: '203.0.113.57:443',
          identityKey: '203.0.113.57:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          sourceType: 'subscription',
          sourceStatus: 'removed_from_source',
          enabled: 1,
          detectedIpProtocol: 'ipv4',
          ipProtocolSource: 'literal',
          createdAt: nowMs,
          updatedAt: nowMs,
        },
      ]);

      await db.insert(nodeCurrentStates).values([
        {
          nodeId: 'node_m_dual',
          status: 'partial_degraded',
          gfwBlockScope: 'port_blocked',
          remediationHint: 'IPv4 端口被墙，IPv6 连通正常',
          lastBatchId: 'batch_m_1',
          lastCheckedAt: nowMs,
          ruleVersion: 'v2.0',
          explanationText: '双栈单侧被墙',
          evidenceSummaryJson: JSON.stringify({
            ruleVersion: 'v2.0',
            discardedControlGroups: [
              {
                key: 'p1:cn_cm',
                providerAccountId: 'p1',
                probeGroup: 'cn_cm',
                discardedObservations: 2,
              },
            ],
            groups: {
              cn_ct: {
                total: 2,
                success: 1,
                failed: 1,
                successRatePct: 50,
                avgRttMs: 64,
                minRttMs: 64,
                maxRttMs: 64,
                state: 'group_ok',
                failedProviderAccountIds: [],
                controlConfirmedHealthy: true,
                byIpVersion: {
                  v4: { total: 1, success: 0, avgRttMs: null, state: 'group_failed' },
                  v6: { total: 1, success: 1, avgRttMs: 64, state: 'group_ok' },
                },
              },
              cn_cu: {
                total: 2,
                success: 0,
                failed: 2,
                successRatePct: 0,
                avgRttMs: null,
                minRttMs: null,
                maxRttMs: null,
                state: 'group_failed',
                failedProviderAccountIds: ['p1'],
                // Unverified control check (e.g. enableControlCheckOnFailure=false or control incomplete):
                // surviving failed groups MUST map to 'fail', NEVER 'probe_error'!
                controlConfirmedHealthy: false,
              },
              overseas: {
                total: 2,
                success: 2,
                failed: 0,
                successRatePct: 100,
                avgRttMs: 15,
                minRttMs: 14,
                maxRttMs: 16,
                state: 'group_ok',
                failedProviderAccountIds: [],
                controlConfirmedHealthy: null,
              },
            },
          }),
        },
        {
          nodeId: 'node_m_gfw',
          status: 'gfw_blocked',
          gfwBlockScope: 'port_blocked',
          remediationHint: '端口被墙：建议尝试切换服务端口',
          lastBatchId: 'batch_m_1',
          lastCheckedAt: nowMs,
          ruleVersion: 'v2.0',
          explanationText: '海外正常但大陆三网失败',
          evidenceSummaryJson: JSON.stringify({
            ruleVersion: 'v2.0',
            groups: {
              cn_ct: {
                total: 1,
                success: 0,
                failed: 1,
                successRatePct: 0,
                avgRttMs: null,
                minRttMs: null,
                maxRttMs: null,
                state: 'group_failed',
                failedProviderAccountIds: ['p1'],
                controlConfirmedHealthy: true,
              },
              overseas: {
                total: 1,
                success: 1,
                failed: 0,
                successRatePct: 100,
                avgRttMs: 18,
                minRttMs: 18,
                maxRttMs: 18,
                state: 'group_ok',
                failedProviderAccountIds: [],
                controlConfirmedHealthy: null,
              },
            },
          }),
        },
      ]);

      // Dashboard summary returns nodeLatencyMatrix with ONLY enabled active nodes, degraded dual-stack cell, and abnormalNodes scope/hint
      const dashRes = await apiJson<{
        abnormalNodes: Array<{
          nodeId: string;
          gfwBlockScope: string;
          remediationHint: string | null;
        }>;
        nodeLatencyMatrix: Array<{
          nodeId: string;
          status: string;
          ipProtocol: string;
          gfwBlockScope: string;
          remediationHint: string | null;
          cnCt: {
            state: string;
            avgRttMs: number | null;
            byIpVersion?: {
              v4?: { state: string; avgRttMs: number | null };
              v6?: { state: string; avgRttMs: number | null };
            };
          };
          cnCu: { state: string };
          cnCm: { state: string };
          overseas: { state: string; avgRttMs: number | null };
        }>;
        quotaEstimate: {
          diagnostics: { dualStackNodeRatio: number };
        };
      }>('/api/v1/dashboard/summary', { cookie });

      expect(dashRes.res.status).toBe(200);
      const matrix = dashRes.json.data?.nodeLatencyMatrix ?? [];
      expect(matrix.map((m) => m.nodeId).sort()).toEqual([
        'node_m_dual',
        'node_m_gfw',
        'node_m_unchecked',
      ]);

      const dualRow = matrix.find((m) => m.nodeId === 'node_m_dual');
      // Review Focus #5: dual-stack v4 fail + v6 ok MUST be 'degraded', NEVER 'ok'
      expect(dualRow?.cnCt.state).toBe('degraded');
      expect(dualRow?.cnCt.byIpVersion).toEqual({
        v4: { state: 'fail', avgRttMs: null },
        v6: { state: 'ok', avgRttMs: 64 },
      });
      // Fix Round 1 #1: surviving group_failed with controlConfirmedHealthy=false maps to 'fail'
      expect(dualRow?.cnCu.state).toBe('fail');
      // Fix Round 1 #1: group discarded due to failed control check maps to 'probe_error'
      expect(dualRow?.cnCm.state).toBe('probe_error');
      expect(dualRow?.overseas.state).toBe('ok');
      expect(dualRow?.overseas.avgRttMs).toBe(15);

      const gfwRow = matrix.find((m) => m.nodeId === 'node_m_gfw');
      expect(gfwRow?.status).toBe('gfw_blocked');
      expect(gfwRow?.gfwBlockScope).toBe('port_blocked');
      expect(gfwRow?.remediationHint).toContain('切换服务端口');
      expect(gfwRow?.cnCt.state).toBe('fail');
      expect(gfwRow?.cnCu.state).toBe('untested');

      const uncheckedRow = matrix.find((m) => m.nodeId === 'node_m_unchecked');
      expect(uncheckedRow?.status).toBe('unchecked');
      expect(uncheckedRow?.cnCt.state).toBe('untested');

      const abGfw = dashRes.json.data?.abnormalNodes.find((a) => a.nodeId === 'node_m_gfw');
      expect(abGfw?.gfwBlockScope).toBe('port_blocked');
      expect(abGfw?.remediationHint).toContain('切换服务端口');
      // 1 of 3 active enabled nodes is dual_stack -> dualStackNodeRatio ≈ 0.3333
      expect(dashRes.json.data?.quotaEstimate.diagnostics.dualStackNodeRatio).toBeCloseTo(1 / 3, 3);

      // 2. GET /api/v1/nodes/:id returns aux:${endpointKey}|% observations alongside normal observations
      await db.insert(probeObservations).values([
        {
          id: 'obs_norm_1',
          batchId: 'batch_m_1',
          taskId: 'task_norm_1',
          targetKey: '[2001:db8::99]:443',
          providerAccountId: 'p1',
          providerType: 'self_hosted',
          checkType: 'tcping',
          probeCode: 'sh_ct',
          probeGroup: 'cn_ct',
          ipVersion: 6,
          success: 0,
          errorClass: 'timeout',
          observedAt: nowMs - 1000,
        },
        {
          id: 'obs_aux_1',
          batchId: 'batch_m_1',
          taskId: 'task_aux_1',
          targetKey: 'aux:[2001:db8::99]:443|p:80|v6',
          providerAccountId: 'p1',
          providerType: 'self_hosted',
          checkType: 'tcping',
          probeCode: 'sh_ct',
          probeGroup: 'cn_ct',
          ipVersion: 6,
          success: 1,
          rttAvgMs: 42,
          errorClass: 'none',
          observedAt: nowMs,
        },
      ]);

      const detailRes = await apiJson<{
        detectedIpProtocol: string;
        ipProtocolSource: string;
        currentState: { gfwBlockScope: string; remediationHint: string | null } | null;
        latestObservations: Array<{ id: string; targetKey: string }>;
        auxObservations: Array<{ id: string; targetKey: string }>;
      }>('/api/v1/nodes/node_m_gfw', { cookie });
      expect(detailRes.res.status).toBe(200);
      expect(detailRes.json.data?.detectedIpProtocol).toBe('ipv6');
      expect(detailRes.json.data?.ipProtocolSource).toBe('literal');
      expect(detailRes.json.data?.currentState?.gfwBlockScope).toBe('port_blocked');
      expect(detailRes.json.data?.latestObservations.map((o) => o.id)).toContain('obs_aux_1');
      expect(detailRes.json.data?.auxObservations.map((o) => o.id)).toEqual(['obs_aux_1']);

      // 3. PATCH /api/v1/nodes/:id updates ipVersionOverride & auxDiagnosticPorts and stores them in manual_override_json
      const patchRes = await apiJson<{
        ipVersionOverride: string;
        detectedIpProtocol: string;
        ipProtocolSource: string;
        auxDiagnosticPorts: number[];
        manualOverrides: string[];
      }>('/api/v1/nodes/node_m_dual', {
        method: 'PATCH',
        cookie,
        body: {
          ipVersionOverride: 'ipv6',
          auxDiagnosticPorts: [80, 22],
        },
      });
      expect(patchRes.res.status).toBe(200);
      expect(patchRes.json.data?.ipVersionOverride).toBe('ipv6');
      expect(patchRes.json.data?.detectedIpProtocol).toBe('ipv6');
      expect(patchRes.json.data?.ipProtocolSource).toBe('manual_override');
      expect(patchRes.json.data?.auxDiagnosticPorts).toEqual([80, 22]);
      expect(patchRes.json.data?.manualOverrides).toContain('ipVersionOverride');
      expect(patchRes.json.data?.manualOverrides).toContain('auxDiagnosticPorts');

      // 4. POST /api/v1/nodes/:id/refresh-dns & POST /api/v1/nodes/refresh-dns-batch
      const origFetch = globalThis.fetch;
      let dohFetchCount = 0;
      globalThis.fetch = (async (input: RequestInfo | URL) => {
        dohFetchCount += 1;
        const url = new URL(String(input));
        const type = url.searchParams.get('type');
        if (type === 'A') {
          return new Response(
            JSON.stringify({ Status: 0, Answer: [] }),
            { status: 200, headers: { 'Content-Type': 'application/dns-json' } },
          );
        }
        return new Response(
          JSON.stringify({
            Status: 0,
            Answer: [{ name: url.searchParams.get('name'), type: 28, TTL: 600, data: '2001:db8::cafe' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/dns-json' } },
        );
      }) as typeof fetch;

      try {
        // Literal IPv6 refresh uses 0 DoH fetches
        const litRefresh = await apiJson<{
          detectedIpProtocol: string;
          subrequestsUsed: number;
        }>('/api/v1/nodes/node_m_gfw/refresh-dns', { method: 'POST', cookie });
        expect(litRefresh.res.status).toBe(200);
        expect(litRefresh.json.data?.detectedIpProtocol).toBe('ipv6');
        expect(litRefresh.json.data?.subrequestsUsed).toBe(0);
        expect(dohFetchCount).toBe(0);

        // Domain node refresh queries DoH A + AAAA and updates D1
        const createDomain = await apiJson<{ id: string; detectedIpProtocol: string }>('/api/v1/nodes', {
          method: 'POST',
          cookie,
          body: {
            name: 'Pure-AAAA-Node',
            host: 'aaaa-only.example.com',
            port: 443,
            auxDiagnosticPorts: [80],
          },
        });
        expect(createDomain.res.status).toBe(201);
        expect(createDomain.json.data?.detectedIpProtocol).toBe('unknown');
        const domainNodeId = createDomain.json.data!.id;

        const domainRefresh = await apiJson<{
          detectedIpProtocol: string;
          ipProtocolSource: string;
          dnsResolvedIpv6: string[];
          subrequestsUsed: number;
        }>(`/api/v1/nodes/${domainNodeId}/refresh-dns`, { method: 'POST', cookie });
        expect(domainRefresh.res.status).toBe(200);
        expect(domainRefresh.json.data?.detectedIpProtocol).toBe('ipv6');
        expect(domainRefresh.json.data?.ipProtocolSource).toBe('dns_aaaa_only');
        expect(domainRefresh.json.data?.dnsResolvedIpv6).toEqual(['2001:db8::cafe']);
        expect(domainRefresh.json.data?.subrequestsUsed).toBe(2);

        // Batch DNS refresh endpoint refreshes selected nodes
        const batchRefresh = await apiJson<{
          refreshedCount: number;
          queuedCount: number;
          totalTargets: number;
        }>('/api/v1/nodes/refresh-dns-batch', {
          method: 'POST',
          cookie,
          body: { nodeIds: [domainNodeId, 'node_m_gfw'] },
        });
        expect(batchRefresh.res.status).toBe(200);
        expect(batchRefresh.json.data?.totalTargets).toBe(2);
        expect(batchRefresh.json.data?.refreshedCount).toBe(2);
        expect(batchRefresh.json.data?.queuedCount).toBe(0);
      } finally {
        globalThis.fetch = origFetch;
      }
    });

    it('Final Fix Wave (#3): refresh-dns-batch preserves valid cached IPs/protocol on transient DoH failure, tracks failedCount/failedHostCount separately, and enqueueDnsRefreshChunks uses sendBatch in <=100 chunks', async () => {
      await resetDb();
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;
      const db = createDb(env.DB);
      const t0 = Date.now() - 120_000;

      // Seed 3 nodes: (1) cached dual-stack domain that hits transient DoH 503, (2) ok domain, (3) literal IPv4
      await db.insert(nodes).values([
        {
          id: 'n_dns_fail_cached',
          name: 'Cached-Dual-Transient-Fail',
          host: 'flaky-doh.example.com',
          port: 443,
          endpointKey: 'flaky-doh.example.com:443',
          identityKey: 'flaky-doh.example.com:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          ipVersionOverride: 'auto',
          detectedIpProtocol: 'dual_stack',
          ipProtocolSource: 'dns_dual',
          dnsResolvedIpv4Json: JSON.stringify(['203.0.113.10']),
          dnsResolvedIpv6Json: JSON.stringify(['2606:4700::10']),
          dnsCheckedAt: t0,
          dnsTtlExpiresAt: t0 + 60_000,
          createdAt: t0,
          updatedAt: t0,
        },
        {
          id: 'n_dns_ok_domain',
          name: 'Healthy-DoH-Domain',
          host: 'healthy-doh.example.com',
          port: 443,
          endpointKey: 'healthy-doh.example.com:443',
          identityKey: 'healthy-doh.example.com:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          ipVersionOverride: 'auto',
          detectedIpProtocol: 'unknown',
          ipProtocolSource: 'unknown',
          createdAt: t0,
          updatedAt: t0,
        },
        {
          id: 'n_dns_lit_v4',
          name: 'Literal-V4',
          host: '1.1.1.1',
          port: 443,
          endpointKey: '1.1.1.1:443',
          identityKey: '1.1.1.1:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          ipVersionOverride: 'auto',
          detectedIpProtocol: 'ipv4',
          ipProtocolSource: 'literal',
          createdAt: t0,
          updatedAt: t0,
        },
      ]);

      const origFetch = globalThis.fetch;
      globalThis.fetch = (async (input: RequestInfo | URL) => {
        const url = new URL(String(input));
        const name = (url.searchParams.get('name') ?? '').toLowerCase();
        const type = url.searchParams.get('type');
        if (name === 'flaky-doh.example.com') {
          return new Response('Upstream DoH 503', { status: 503 });
        }
        if (name === 'healthy-doh.example.com' && type === 'A') {
          return new Response(
            JSON.stringify({
              Status: 0,
              Answer: [{ name, type: 1, TTL: 600, data: '203.0.113.20' }],
            }),
            { status: 200, headers: { 'Content-Type': 'application/dns-json' } },
          );
        }
        return new Response(
          JSON.stringify({ Status: 0, Answer: [] }),
          { status: 200, headers: { 'Content-Type': 'application/dns-json' } },
        );
      }) as typeof fetch;

      try {
        const beforeCall = Date.now();
        const res = await apiJson<{
          refreshedCount: number;
          failedCount: number;
          queuedCount: number;
          totalTargets: number;
          refreshedHostCount: number;
          failedHostCount: number;
          queuedHostCount: number;
        }>('/api/v1/nodes/refresh-dns-batch', {
          method: 'POST',
          cookie,
          body: { nodeIds: ['n_dns_fail_cached', 'n_dns_ok_domain', 'n_dns_lit_v4'] },
        });

        expect(res.res.status).toBe(200);
        expect(res.json.data?.totalTargets).toBe(3);
        expect(res.json.data?.refreshedCount).toBe(2); // literal IPv4 + healthy domain only
        expect(res.json.data?.failedCount).toBe(1);
        expect(res.json.data?.refreshedHostCount).toBe(1);
        expect(res.json.data?.failedHostCount).toBe(1);
        expect(res.json.data?.queuedCount).toBe(0);

        // Failed node MUST retain last-known-good protocol & IPs while setting short retry TTL & warning
        const cachedRow = await db
          .select()
          .from(nodes)
          .where(eq(nodes.id, 'n_dns_fail_cached'))
          .get();
        expect(cachedRow?.detectedIpProtocol).toBe('dual_stack');
        expect(cachedRow?.ipProtocolSource).toBe('dns_dual');
        expect(JSON.parse(cachedRow?.dnsResolvedIpv4Json ?? '[]')).toEqual(['203.0.113.10']);
        expect(JSON.parse(cachedRow?.dnsResolvedIpv6Json ?? '[]')).toEqual(['2606:4700::10']);
        expect(cachedRow?.dnsConflictWarning).toContain('DoH 刷新失败');
        expect(cachedRow?.dnsTtlExpiresAt).toBeGreaterThanOrEqual(beforeCall + 290_000);
        expect(cachedRow?.dnsTtlExpiresAt).toBeLessThanOrEqual(Date.now() + 310_000);

        // Healthy domain node updated properly
        const okRow = await db
          .select()
          .from(nodes)
          .where(eq(nodes.id, 'n_dns_ok_domain'))
          .get();
        expect(okRow?.detectedIpProtocol).toBe('ipv4');
        expect(okRow?.ipProtocolSource).toBe('dns_a_only');
      } finally {
        globalThis.fetch = origFetch;
      }

      // Verify enqueueDnsRefreshChunks batches via queue.sendBatch in <=100 chunks (not per-chunk send!)
      const batchSizes: number[] = [];
      let sendCalls = 0;
      const batchQueue = {
        async send() {
          sendCalls += 1;
        },
        async sendBatch(messages: Iterable<MessageSendRequest<unknown>>) {
          batchSizes.push(Array.from(messages).length);
        },
      } as unknown as Queue;

      // 1050 unique domain hosts -> 105 chunk messages -> 2 sendBatch calls (100 + 5), 0 send calls!
      const manyTargets = Array.from({ length: 1050 }, (_, idx) => ({
        id: `n_bulk_${idx}`,
        host: `bulk-${idx}.example.com`,
      }));
      const sentCount = await enqueueDnsRefreshChunks(batchQueue, manyTargets, { force: true });
      expect(sentCount).toBe(105);
      expect(sendCalls).toBe(0);
      expect(batchSizes).toEqual([100, 5]);

      // Fallback to queue.send when sendBatch is unavailable
      let fallbackSendCalls = 0;
      const sendOnlyQueue = {
        async send() {
          fallbackSendCalls += 1;
        },
      } as unknown as Queue;
      const fallbackSent = await enqueueDnsRefreshChunks(
        sendOnlyQueue,
        manyTargets.slice(0, 25),
      );
      expect(fallbackSent).toBe(3);
      expect(fallbackSendCalls).toBe(3);
    });

    it('Final Fix Wave (#6): dashboard/summary, nodes/:id, and nodes/:id/history preserve Dual-Stack Row 6 endpoint_unreachable gfwBlockScope & remediationHint while masking healthy/indeterminate', async () => {
      await resetDb();
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;
      const db = createDb(env.DB);
      const t0 = Date.now() - 30_000;

      await db.insert(checkPlans).values({
        id: 'plan_f6_api',
        name: 'Plan F6 API',
        enabled: 1,
        targetSelectorJson: '{"mode":"all"}',
        cronExpr: '*/30 * * * *',
        timezone: 'Asia/Shanghai',
        checkStrategy: 'full',
        enabledCheckTypesJson: JSON.stringify(['tcping', 'icmp_ping']),
        stagesConfigJson: '{}',
        pollingConfigJson: '{}',
        thresholdsJson: '{}',
        createdAt: t0,
        updatedAt: t0,
      });

      await db.insert(checkBatches).values({
        id: 'b_f6_api',
        planId: 'plan_f6_api',
        triggerType: 'schedule',
        mutateHysteresis: 1,
        sendNotifications: 0,
        scheduledForUtc: t0,
        status: 'completed',
        currentStage: 'done',
        ruleVersion: 'v2.0',
        snapshotJson: '{"nodes":[]}',
        deadlineAt: t0 + 300_000,
        startedAt: t0,
        finishedAt: t0 + 5_000,
      });

      await db.insert(nodes).values([
        {
          id: 'n_f6_api_row6',
          name: 'Dual-Row6-API',
          host: 'row6-api.example.com',
          port: 443,
          endpointKey: 'row6-api.example.com:443',
          identityKey: 'row6-api.example.com:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'dual_stack',
          ipProtocolSource: 'dns_dual',
          createdAt: t0,
          updatedAt: t0,
        },
        {
          id: 'n_f6_api_indet',
          name: 'Indet-API',
          host: 'indet-api.example.com',
          port: 443,
          endpointKey: 'indet-api.example.com:443',
          identityKey: 'indet-api.example.com:443||tcp',
          transportFamily: 'tcp',
          probeCapability: 'tcp_supported',
          tagsJson: '[]',
          sourceType: 'manual',
          sourceStatus: 'active',
          enabled: 1,
          detectedIpProtocol: 'ipv4',
          ipProtocolSource: 'dns_a_only',
          createdAt: t0,
          updatedAt: t0,
        },
      ]);

      await db.insert(nodeCurrentStates).values([
        {
          nodeId: 'n_f6_api_row6',
          status: 'endpoint_unreachable',
          gfwBlockScope: 'port_blocked',
          remediationHint: '端口被墙：建议尝试切换服务端口。',
          sourcePlanId: 'plan_f6_api',
          lastBatchId: 'b_f6_api',
          lastCheckedAt: t0,
          lastValidCheckAt: t0,
          lastStatusChangedAt: t0,
          ruleVersion: 'v2.0',
          explanationText: 'IPv4：被墙（被墙 · 端口）；IPv6：端点连接失败',
        },
        {
          nodeId: 'n_f6_api_indet',
          status: 'check_error_indeterminate',
          gfwBlockScope: 'ip_blocked',
          remediationHint: 'IP 被墙：建议更换 IP。',
          sourcePlanId: 'plan_f6_api',
          lastBatchId: 'b_f6_api',
          lastCheckedAt: t0,
          lastValidCheckAt: t0,
          lastStatusChangedAt: t0,
          ruleVersion: 'v2.0',
          explanationText: '无法判断',
        },
      ]);

      await db.insert(nodePlanStates).values([
        {
          nodeId: 'n_f6_api_row6',
          planId: 'plan_f6_api',
          status: 'endpoint_unreachable',
          rawCandidateStatus: 'endpoint_unreachable',
          gfwBlockScope: 'port_blocked',
          remediationHint: '端口被墙：建议尝试切换服务端口。',
          consecutiveAbnormalRounds: 2,
          consecutiveHealthyRounds: 0,
          lastBatchId: 'b_f6_api',
          lastCheckedAt: t0,
          lastValidCheckAt: t0,
          lastStatusChangedAt: t0,
          ruleVersion: 'v2.0',
          explanationText: 'IPv4：被墙（被墙 · 端口）；IPv6：端点连接失败',
        },
      ]);

      await db.insert(nodeBatchSummaries).values([
        {
          id: 'nbs_f6_api_row6',
          batchId: 'b_f6_api',
          planId: 'plan_f6_api',
          nodeId: 'n_f6_api_row6',
          status: 'endpoint_unreachable',
          gfwBlockScope: 'port_blocked',
          remediationHint: '端口被墙：建议尝试切换服务端口。',
          ruleVersion: 'v2.0',
          explanationText: 'IPv4：被墙（被墙 · 端口）；IPv6：端点连接失败',
          createdAt: t0,
        },
        {
          id: 'nbs_f6_api_indet',
          batchId: 'b_f6_api',
          planId: 'plan_f6_api',
          nodeId: 'n_f6_api_indet',
          status: 'check_error_indeterminate',
          gfwBlockScope: 'ip_blocked',
          remediationHint: 'IP 被墙：建议更换 IP。',
          ruleVersion: 'v2.0',
          explanationText: '无法判断',
          createdAt: t0,
        },
      ]);

      // 1. GET /api/v1/dashboard/summary
      const dashRes = await apiJson<{
        abnormalNodes: Array<{
          nodeId: string;
          status: string;
          gfwBlockScope: string;
          remediationHint: string | null;
        }>;
        nodeLatencyMatrix: Array<{
          nodeId: string;
          status: string;
          gfwBlockScope: string;
          remediationHint: string | null;
        }>;
      }>('/api/v1/dashboard/summary', { cookie });
      expect(dashRes.res.status).toBe(200);

      const abRow6 = dashRes.json.data?.abnormalNodes.find((n) => n.nodeId === 'n_f6_api_row6');
      expect(abRow6?.status).toBe('endpoint_unreachable');
      expect(abRow6?.gfwBlockScope).toBe('port_blocked');
      expect(abRow6?.remediationHint).toBe('端口被墙：建议尝试切换服务端口。');

      const matRow6 = dashRes.json.data?.nodeLatencyMatrix.find((n) => n.nodeId === 'n_f6_api_row6');
      expect(matRow6?.status).toBe('endpoint_unreachable');
      expect(matRow6?.gfwBlockScope).toBe('port_blocked');
      expect(matRow6?.remediationHint).toBe('端口被墙：建议尝试切换服务端口。');

      const matIndet = dashRes.json.data?.nodeLatencyMatrix.find((n) => n.nodeId === 'n_f6_api_indet');
      expect(matIndet?.gfwBlockScope).toBe('none');
      expect(matIndet?.remediationHint).toBeNull();

      // 2. GET /api/v1/nodes/:id
      const detailRow6 = await apiJson<{
        currentState: { status: string; gfwBlockScope: string; remediationHint: string | null } | null;
        planStates: Array<{ status: string; gfwBlockScope: string; remediationHint: string | null }>;
      }>('/api/v1/nodes/n_f6_api_row6', { cookie });
      expect(detailRow6.res.status).toBe(200);
      expect(detailRow6.json.data?.currentState?.gfwBlockScope).toBe('port_blocked');
      expect(detailRow6.json.data?.currentState?.remediationHint).toBe('端口被墙：建议尝试切换服务端口。');
      expect(detailRow6.json.data?.planStates[0]?.gfwBlockScope).toBe('port_blocked');
      expect(detailRow6.json.data?.planStates[0]?.remediationHint).toBe('端口被墙：建议尝试切换服务端口。');

      const detailIndet = await apiJson<{
        currentState: { status: string; gfwBlockScope: string; remediationHint: string | null } | null;
      }>('/api/v1/nodes/n_f6_api_indet', { cookie });
      expect(detailIndet.res.status).toBe(200);
      expect(detailIndet.json.data?.currentState?.gfwBlockScope).toBe('none');
      expect(detailIndet.json.data?.currentState?.remediationHint).toBeNull();

      // 3. GET /api/v1/nodes/:id/history
      const histRow6 = await apiJson<{
        summaries: Array<{ status: string; gfwBlockScope: string; remediationHint: string | null }>;
      }>('/api/v1/nodes/n_f6_api_row6/history', { cookie });
      expect(histRow6.res.status).toBe(200);
      expect(histRow6.json.data?.summaries[0]?.gfwBlockScope).toBe('port_blocked');
      expect(histRow6.json.data?.summaries[0]?.remediationHint).toBe('端口被墙：建议尝试切换服务端口。');

      const histIndet = await apiJson<{
        summaries: Array<{ status: string; gfwBlockScope: string; remediationHint: string | null }>;
      }>('/api/v1/nodes/n_f6_api_indet/history', { cookie });
      expect(histIndet.res.status).toBe(200);
      expect(histIndet.json.data?.summaries[0]?.gfwBlockScope).toBe('none');
      expect(histIndet.json.data?.summaries[0]?.remediationHint).toBeNull();
    });

    it('manual_node check updates Dashboard summary, Nodes list, and Node detail consistently for plan-owned nodes without mutating plan hysteresis', async () => {
      const db = createDb(env.DB);
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;
      const t0 = Date.UTC(2026, 11, 10, 3, 34, 4);
      const tOld = t0 - 3 * 3600 * 1000;

      await db.insert(providerAccounts).values({
        id: 'prov_manual_vis',
        providerType: 'globalping',
        name: 'Globalping Manual Vis',
        enabled: 1,
        priority: 10,
        configJson: '{}',
        capabilitiesJson: '{}',
        createdAt: tOld,
        updatedAt: tOld,
      });

      await db.insert(nodes).values({
        id: 'n_dmit_lax',
        name: 'us DMIT_LAX_Reality',
        host: '154.17.2.3',
        port: 443,
        endpointKey: '154.17.2.3:443',
        identityKey: '154.17.2.3:443||tcp',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        sourceType: 'manual',
        sourceStatus: 'active',
        enabled: 1,
        detectedIpProtocol: 'ipv4',
        ipProtocolSource: 'literal_ip',
        createdAt: tOld,
        updatedAt: tOld,
      });

      await db.insert(checkPlans).values({
        id: 'plan_sched_vis',
        name: 'Hourly Scheduled Plan',
        enabled: 1,
        targetSelectorJson: JSON.stringify({ mode: 'all' }),
        cronExpr: '0 * * * *',
        timezone: 'Asia/Shanghai',
        checkStrategy: 'full',
        enabledCheckTypesJson: JSON.stringify(['tcping']),
        stagesConfigJson: JSON.stringify(
          StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_manual_vis',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm', 'overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        ),
        pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
        thresholdsJson: JSON.stringify(ThresholdsSchema.parse({ failConfirmRounds: 2, minValidProbes: 1 })),
        createdAt: tOld,
        updatedAt: tOld,
      });

      // Previous scheduled check recorded endpoint_unreachable 3 hours ago
      await db.insert(nodePlanStates).values({
        nodeId: 'n_dmit_lax',
        planId: 'plan_sched_vis',
        status: 'endpoint_unreachable',
        rawCandidateStatus: 'endpoint_unreachable',
        consecutiveAbnormalRounds: 2,
        consecutiveHealthyRounds: 0,
        lastBatchId: 'batch_sched_old',
        lastCheckedAt: tOld,
        lastValidCheckAt: tOld,
        lastStatusChangedAt: tOld,
        ruleVersion: 'v2.0',
        explanationText: '3小时前定时巡检：端点连接失败',
      });
      await db.insert(nodeCurrentStates).values({
        nodeId: 'n_dmit_lax',
        status: 'endpoint_unreachable',
        sourcePlanId: 'plan_sched_vis',
        lastBatchId: 'batch_sched_old',
        lastCheckedAt: tOld,
        lastValidCheckAt: tOld,
        lastStatusChangedAt: tOld,
        ruleVersion: 'v2.0',
        explanationText: '3小时前定时巡检：端点连接失败',
      });

      // Trigger manual probe (mutateHysteresis=false) that detects GFW block (CN 0%, overseas 100%)
      const sent: QueuePayload[] = [];
      const spyQueue = {
        async send(body: unknown): Promise<void> {
          sent.push(body as QueuePayload);
        },
        async sendBatch(messages: Iterable<{ body: unknown }>): Promise<void> {
          for (const m of messages) sent.push(m.body as QueuePayload);
        },
      } as unknown as Queue;
      const testEnv = { ...env, CHECK_QUEUE: spyQueue } as Cloudflare.Env;

      const manualRes = await triggerManualBatch(
        testEnv,
        {
          type: 'manual_node',
          nodeIds: ['n_dmit_lax'],
          mutateHysteresis: false,
          sendNotifications: false,
          enabledCheckTypes: ['tcping'],
          stagesConfig: StagesConfigSchema.parse({
            primary: [
              {
                providerAccountId: 'prov_manual_vis',
                checkTypes: ['tcping'],
                probeSelection: { groups: ['cn_ct', 'cn_cu', 'cn_cm', 'overseas'], limitPerGroup: 1 },
              },
            ],
            review: [],
            enableControlCheckOnFailure: false,
          }),
        },
        { nowMs: t0 },
      );

      const gfwAdapter: Partial<ProbeProviderAdapter> = {
        submitCheck: async () => ({
          mode: 'sync',
          immediateObservations: [
            { probeCode: 'cn-ct-1', probeGroup: 'cn_ct', ipVersion: 4, success: false, errorClass: 'target_unreachable' },
            { probeCode: 'cn-cu-1', probeGroup: 'cn_cu', ipVersion: 4, success: false, errorClass: 'target_unreachable' },
            { probeCode: 'cn-cm-1', probeGroup: 'cn_cm', ipVersion: 4, success: false, errorClass: 'target_unreachable' },
            { probeCode: 'os-1', probeGroup: 'overseas', ipVersion: 4, success: true, rttAvgMs: 78.8, errorClass: 'none' },
          ],
        }),
      };

      let guard = 0;
      while (sent.length > 0 && guard < 15) {
        guard++;
        const payload = sent.shift()!;
        const batch = {
          queue: 'nodecheck-jobs',
          messages: [
            {
              id: `msg_${guard}`,
              timestamp: new Date(t0),
              body: payload,
              attempts: 1,
              ack: () => {},
              retry: () => {},
            },
          ],
          ackAll: () => {},
          retryAll: () => {},
        } as unknown as MessageBatch<QueuePayload>;
        await handleCheckQueueBatch(batch, testEnv, { adapterOverride: gfwAdapter, nowMs: t0 });
      }

      // 1) Dashboard summary MUST reflect gfw_blocked (not old endpoint_unreachable)!
      const dashRes = await apiJson<{
        nodeCounts: { byStatus: Record<string, number> };
        abnormalNodes: Array<{ nodeId: string; status: string; lastCheckedAt: number | null; lastBatchId: string | null }>;
        nodeLatencyMatrix: Array<{ nodeId: string; status: string; lastCheckedAt: number | null }>;
      }>('/api/v1/dashboard/summary', { cookie });
      expect(dashRes.res.status).toBe(200);
      expect(dashRes.json.data?.nodeCounts.byStatus.gfw_blocked).toBe(1);
      expect(dashRes.json.data?.nodeCounts.byStatus.endpoint_unreachable).toBe(0);
      expect(dashRes.json.data?.abnormalNodes[0]).toMatchObject({
        nodeId: 'n_dmit_lax',
        status: 'gfw_blocked',
        lastCheckedAt: t0,
        lastBatchId: manualRes.batchId,
      });
      expect(dashRes.json.data?.nodeLatencyMatrix[0]).toMatchObject({
        nodeId: 'n_dmit_lax',
        status: 'gfw_blocked',
        lastCheckedAt: t0,
      });

      // 2) Nodes list MUST reflect gfw_blocked & t0!
      const nodesRes = await apiJson<{
        items: Array<{
          id: string;
          currentState: { status: string; lastCheckedAt: number | null; lastBatchId: string | null } | null;
        }>;
      }>('/api/v1/nodes', { cookie });
      expect(nodesRes.res.status).toBe(200);
      expect(nodesRes.json.data?.items[0]?.currentState).toMatchObject({
        status: 'gfw_blocked',
        lastCheckedAt: t0,
        lastBatchId: manualRes.batchId,
      });

      // 3) Node detail MUST reflect gfw_blocked at the top header AND keep planStates isolated!
      const detailRes = await apiJson<{
        currentState: { status: string; lastCheckedAt: number | null; lastBatchId: string | null } | null;
        planStates: Array<{ planId: string; status: string; consecutiveAbnormalRounds: number }>;
      }>('/api/v1/nodes/n_dmit_lax', { cookie });
      expect(detailRes.res.status).toBe(200);
      expect(detailRes.json.data?.currentState).toMatchObject({
        status: 'gfw_blocked',
        lastCheckedAt: t0,
        lastBatchId: manualRes.batchId,
      });
      expect(detailRes.json.data?.planStates[0]).toMatchObject({
        planId: 'plan_sched_vis',
        status: 'endpoint_unreachable',
        consecutiveAbnormalRounds: 2,
      });
    });

    it('GET and POST /api/v1/settings/update-check proxy GitHub version checks with 6h D1 caching and CSRF protection', async () => {
      const login = await loginAsAdmin();
      const cookie = login.cookiePair;
      let upstreamCalls = 0;
      const origFetch = globalThis.fetch;

      globalThis.fetch = (async (input: RequestInfo | URL): Promise<Response> => {
        const url = String(input);
        if (url === 'https://api.github.com/repos/Lord2333/NodeCheck/releases/latest') {
          upstreamCalls += 1;
          return new Response(
            JSON.stringify({
              tag_name: upstreamCalls === 1 ? 'v9.1.0' : 'v9.2.0',
              name: upstreamCalls === 1 ? 'V9.1.0' : 'V9.2.0',
              html_url: 'https://github.com/Lord2333/NodeCheck/releases/tag/v9.1.0',
              body: 'Release highlights',
              published_at: '2026-12-10T04:00:00Z',
              draft: false,
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        return new Response('not found', { status: 404 });
      }) as typeof fetch;

      try {
        // First GET fetches live and caches in D1
        const first = await apiJson<{
          currentVersion: string;
          latestVersion: string | null;
          hasUpdate: boolean;
          source: string | null;
          cached: boolean;
          error: string | null;
        }>('/api/v1/settings/update-check', { cookie });
        expect(first.res.status).toBe(200);
        expect(first.json.data).toMatchObject({
          currentVersion: APP_VERSION,
          latestVersion: 'V9.1.0',
          hasUpdate: true,
          source: 'github_release',
          cached: false,
          error: null,
        });
        expect(upstreamCalls).toBe(1);

        // Second GET serves fresh D1 cache without hitting GitHub
        const second = await apiJson<{
          latestVersion: string | null;
          hasUpdate: boolean;
          cached: boolean;
        }>('/api/v1/settings/update-check', { cookie });
        expect(second.res.status).toBe(200);
        expect(second.json.data).toMatchObject({
          latestVersion: 'V9.1.0',
          hasUpdate: true,
          cached: true,
        });
        expect(upstreamCalls).toBe(1);

        // POST without CSRF header MUST be rejected (403)
        const noCsrf = await apiJson('/api/v1/settings/update-check', {
          method: 'POST',
          cookie,
          csrf: false,
        });
        expect(noCsrf.res.status).toBe(403);

        // POST with CSRF forces fresh upstream check
        const forced = await apiJson<{
          latestVersion: string | null;
          hasUpdate: boolean;
          cached: boolean;
        }>('/api/v1/settings/update-check', {
          method: 'POST',
          cookie,
        });
        expect(forced.res.status).toBe(200);
        expect(forced.json.data).toMatchObject({
          latestVersion: 'V9.2.0',
          hasUpdate: true,
          cached: false,
        });
        expect(upstreamCalls).toBe(2);
      } finally {
        globalThis.fetch = origFetch;
      }
    });
  });
});

