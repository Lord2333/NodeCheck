import { eq } from 'drizzle-orm';
import { Hono } from 'hono';
import { ZodError } from 'zod';
import { createDb } from '../db/client';
import { adminSessions } from '../db/schema';
import { verifyCfAccessJwt } from '../security/cf-access';
import { sha256Hex } from '../security/crypto';
import { createLogger } from '../security/redact';
import { SsrfBlockedError } from '../security/ssrf';
import {
  ApiError,
  SESSION_COOKIE_NAME,
  type ApiAppEnv,
  type CfAccessVerifier,
  extractClientIp,
  fail,
  formatZodIssues,
  getCookieValue,
  loadAuthSetting,
  loadCfAccessSetting,
} from './helpers';
import { createAuthRoutes } from './routes/auth';
import { createBatchesRoutes } from './routes/batches';
import { createDashboardRoutes } from './routes/dashboard';
import { createDlqRoutes } from './routes/dlq';
import { createNodesRoutes } from './routes/nodes';
import { createNotificationsRoutes } from './routes/notifications';
import { createPlansRoutes } from './routes/plans';
import { createProvidersRoutes } from './routes/providers';
import { createSettingsRoutes } from './routes/settings';
import { createSubscriptionsRoutes } from './routes/subscriptions';

export type { CfAccessSettingsDoc, CfAccessVerifier, CfAccessVerifyResult } from './helpers';

const apiLogger = createLogger('api');

const SAFE_HTTP_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const SESSION_TOUCH_INTERVAL_MS = 60_000;

const defaultCfAccessVerifier: CfAccessVerifier = async (request, config) => {
  const result = await verifyCfAccessJwt(request, config);
  return {
    authenticated: result.valid,
    email: result.email,
    subject: result.subject,
    error: result.error,
    forbidden: result.forbidden,
  };
};

let registeredCfAccessVerifier: CfAccessVerifier | null = defaultCfAccessVerifier;

/**
 * Registers or overrides the Cloudflare Access JWT verifier used for `dual_layer` / `sso_bypass`.
 */
export function setCfAccessVerifier(verifier: CfAccessVerifier | null): void {
  registeredCfAccessVerifier = verifier;
}

export interface CreateApiAppOptions {
  verifyCfAccessJwt?: CfAccessVerifier | null;
}

function isPublicAuthPath(method: string, pathname: string): boolean {
  if (method !== 'POST') {
    return false;
  }
  return pathname === '/api/v1/auth/login' || pathname === '/api/v1/auth/logout';
}

export function createApiApp(options?: CreateApiAppOptions): Hono<ApiAppEnv> {
  const app = new Hono<ApiAppEnv>();

  // -------------------------------------------------------------------------
  // Global 404 & Error Handlers (unified { ok, data, error } envelope)
  // -------------------------------------------------------------------------

  app.notFound((c) => fail(c, 404, 'NOT_FOUND', 'Route not found'));

  app.onError((err, c) => {
    if (err instanceof ApiError) {
      if (err.headers) {
        for (const [k, v] of Object.entries(err.headers)) {
          c.header(k, v);
        }
      }
      return fail(c, err.status, err.code, err.message, err.details);
    }

    if (err instanceof SsrfBlockedError) {
      return fail(c, 400, 'SSRF_BLOCKED', err.message);
    }

    if (err instanceof ZodError) {
      return fail(c, 400, 'VALIDATION_ERROR', 'Invalid request payload', formatZodIssues(err));
    }

    apiLogger.error('Unhandled API error', {
      requestId: c.get('requestId') ?? null,
      method: c.req.method,
      path: c.req.path,
      error: err,
    });
    return fail(c, 500, 'INTERNAL_ERROR', 'Internal server error');
  });

  // -------------------------------------------------------------------------
  // 1. Request Context & Security Headers for /api/v1/*
  // -------------------------------------------------------------------------

  app.use('/api/v1/*', async (c, next) => {
    c.set('db', createDb(c.env.DB));
    c.set('clientIp', extractClientIp(c.req.raw));
    c.set('requestId', c.req.header('CF-Ray') ?? crypto.randomUUID());
    c.set('auth', null);

    c.header('Cache-Control', 'no-store');
    c.header('X-Content-Type-Options', 'nosniff');

    await next();
  });

  // -------------------------------------------------------------------------
  // 2. CSRF Enforcement on ALL non-safe methods under /api/v1/*
  // -------------------------------------------------------------------------

  app.use('/api/v1/*', async (c, next) => {
    const method = c.req.method.toUpperCase();
    if (!SAFE_HTTP_METHODS.has(method)) {
      const csrfHeader = c.req.header('X-NC-CSRF');
      if (csrfHeader !== '1') {
        return fail(c, 403, 'CSRF_REQUIRED', 'Missing or invalid X-NC-CSRF header');
      }

      const originHeader = c.req.header('Origin');
      const expectedOrigin = new URL(c.req.url).origin;
      if (!originHeader || originHeader !== expectedOrigin) {
        return fail(
          c,
          403,
          'CSRF_ORIGIN_MISMATCH',
          'Missing or mismatched Origin header',
        );
      }
    }

    await next();
  });

  // -------------------------------------------------------------------------
  // 3. Authentication Middleware (Session Cookie + Cloudflare Access Hook)
  // -------------------------------------------------------------------------

  app.use('/api/v1/*', async (c, next) => {
    const method = c.req.method.toUpperCase();
    const pathname = new URL(c.req.url).pathname;
    const isPublicAuth = isPublicAuthPath(method, pathname);

    const db = c.get('db');
    const nowMs = Date.now();
    const verifier =
      options && 'verifyCfAccessJwt' in options && options.verifyCfAccessJwt !== undefined
        ? options.verifyCfAccessJwt
        : registeredCfAccessVerifier;

    let cfAccessEmail: string | undefined;

    const cfAccess = await loadCfAccessSetting(db);
    if (cfAccess.mode === 'dual_layer' || cfAccess.mode === 'sso_bypass') {
      if (!verifier) {
        return fail(
          c,
          503,
          'CF_ACCESS_UNAVAILABLE',
          'Cloudflare Access authentication is enabled but no JWT verifier is registered',
        );
      }
      if (!cfAccess.teamDomain || !cfAccess.aud) {
        return fail(
          c,
          503,
          'CF_ACCESS_MISCONFIGURED',
          'Cloudflare Access requires teamDomain and aud to be configured',
        );
      }
      if (cfAccess.mode === 'sso_bypass' && cfAccess.allowedEmails.length === 0) {
        return fail(
          c,
          503,
          'CF_ACCESS_MISCONFIGURED',
          'Cloudflare Access sso_bypass mode requires a non-empty allowedEmails allowlist',
        );
      }

      const cfResult = await verifier(c.req.raw, cfAccess);
      if (!cfResult.authenticated) {
        if (cfResult.forbidden) {
          return fail(
            c,
            403,
            'CF_ACCESS_FORBIDDEN',
            cfResult.error ?? 'Email is not allowed by Cloudflare Access policy',
          );
        }
        return fail(
          c,
          401,
          'CF_ACCESS_UNAUTHORIZED',
          cfResult.error ?? 'Cloudflare Access authentication required',
        );
      }

      if (cfAccess.mode === 'sso_bypass') {
        const emailLower = cfResult.email?.toLowerCase();
        const allowed =
          Boolean(emailLower) &&
          cfAccess.allowedEmails.some((e) => e.toLowerCase() === emailLower);
        if (!allowed) {
          return fail(
            c,
            403,
            'CF_ACCESS_FORBIDDEN',
            'Email is not allowed by Cloudflare Access policy',
          );
        }

        c.set('auth', {
          actor: cfResult.email ?? cfResult.subject ?? 'cf_access',
          method: 'cf_access_sso',
          email: cfResult.email,
          sessionExpiresAt: null,
          mustChangePassword: false,
        });
        await next();
        return;
      }

      if (cfAccess.allowedEmails.length > 0) {
        const emailLower = cfResult.email?.toLowerCase();
        const allowed =
          Boolean(emailLower) &&
          cfAccess.allowedEmails.some((e) => e.toLowerCase() === emailLower);
        if (!allowed) {
          return fail(
            c,
            403,
            'CF_ACCESS_FORBIDDEN',
            'Email is not allowed by Cloudflare Access policy',
          );
        }
      }

      cfAccessEmail = cfResult.email;
    }

    if (isPublicAuth) {
      await next();
      return;
    }

    const rawToken = getCookieValue(c.req.header('Cookie'), SESSION_COOKIE_NAME);
    if (!rawToken) {
      return fail(c, 401, 'UNAUTHORIZED', 'Authentication required');
    }

    const tokenHash = await sha256Hex(rawToken);
    const session = await db
      .select()
      .from(adminSessions)
      .where(eq(adminSessions.tokenHash, tokenHash))
      .get();

    if (!session) {
      return fail(c, 401, 'UNAUTHORIZED', 'Invalid or expired session');
    }

    if (session.expiresAt <= nowMs) {
      await db.delete(adminSessions).where(eq(adminSessions.id, session.id));
      return fail(c, 401, 'UNAUTHORIZED', 'Session expired');
    }

    if (nowMs - session.lastSeenAt > SESSION_TOUCH_INTERVAL_MS) {
      await db
        .update(adminSessions)
        .set({ lastSeenAt: nowMs })
        .where(eq(adminSessions.id, session.id));
    }

    const storedAuth = await loadAuthSetting(db);
    c.set('auth', {
      actor: cfAccessEmail ?? 'admin',
      method: cfAccessEmail ? 'cf_access_dual' : 'session',
      sessionId: session.id,
      sessionExpiresAt: session.expiresAt,
      email: cfAccessEmail,
      mustChangePassword: storedAuth === null,
    });

    await next();
  });

  // -------------------------------------------------------------------------
  // 4. Mount All 10 REST API Route Modules
  // -------------------------------------------------------------------------

  app.route('/api/v1/auth', createAuthRoutes());
  app.route('/api/v1/dashboard', createDashboardRoutes());
  app.route('/api/v1/nodes', createNodesRoutes());
  app.route('/api/v1/subscriptions', createSubscriptionsRoutes());
  app.route('/api/v1/plans', createPlansRoutes());
  app.route('/api/v1/batches', createBatchesRoutes());
  app.route('/api/v1/dlq', createDlqRoutes());
  app.route('/api/v1/providers', createProvidersRoutes());
  app.route('/api/v1/notifications', createNotificationsRoutes());
  app.route('/api/v1/settings', createSettingsRoutes());

  return app;
}

export const apiApp = createApiApp();
