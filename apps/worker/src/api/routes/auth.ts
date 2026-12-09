import { eq, lte, sql } from 'drizzle-orm';
import { Hono } from 'hono';
import { z } from 'zod';
import { adminSessions, appSettings, loginRateLimits } from '../../db/schema';
import {
  constantTimeEqual,
  hashPassword,
  sha256Hex,
  verifyPassword,
} from '../../security/crypto';
import {
  ApiError,
  LOGIN_LOCKOUT_MS,
  LOGIN_MAX_FAILURES,
  LOGIN_WINDOW_MS,
  SESSION_COOKIE_NAME,
  SESSION_MAX_AGE_MS,
  SESSION_MAX_AGE_SEC,
  type ApiAppEnv,
  buildSessionCookie,
  generateSessionToken,
  getCookieValue,
  loadAuthSetting,
  loadCfAccessSetting,
  ok,
  parseJsonBody,
  recordAuditLog,
  toIpPrefix,
} from '../helpers';

const textEncoder = new TextEncoder();

const LoginBodySchema = z.object({
  password: z.string().min(1).max(256),
});

const ChangePasswordBodySchema = z.object({
  currentPassword: z.string().min(1).max(256),
  newPassword: z.string().min(8, 'Password must be at least 8 characters').max(256),
});

async function verifyAdminPassword(
  password: string,
  env: Cloudflare.Env,
  storedAuth: Awaited<ReturnType<typeof loadAuthSetting>>,
): Promise<boolean> {
  if (storedAuth !== null) {
    // Once initialized in app_settings('auth'), strictly verify PBKDF2-100k; NEVER fall back to INIT_ADMIN_PASSWORD.
    return verifyPassword(password, {
      hash: storedAuth.passwordHash,
      salt: storedAuth.salt,
      iterations: storedAuth.iterations,
      hashVersion: storedAuth.hashVersion,
    });
  }

  const initPassword = env.INIT_ADMIN_PASSWORD;
  if (typeof initPassword !== 'string' || initPassword.length === 0) {
    return false;
  }

  return constantTimeEqual(textEncoder.encode(password), textEncoder.encode(initPassword));
}

export function createAuthRoutes(): Hono<ApiAppEnv> {
  const app = new Hono<ApiAppEnv>();

  app.post('/login', async (c) => {
    const db = c.get('db');
    const clientIp = c.get('clientIp');
    const body = await parseJsonBody(c, LoginBodySchema);
    const nowMs = Date.now();

    const bucketKey = `ip:${await sha256Hex(clientIp)}`;
    const bucket = await db
      .select()
      .from(loginRateLimits)
      .where(eq(loginRateLimits.bucketKey, bucketKey))
      .get();

    if (bucket && bucket.lockedUntil !== null && bucket.lockedUntil > nowMs) {
      const retryAfterSec = Math.max(1, Math.ceil((bucket.lockedUntil - nowMs) / 1000));
      throw new ApiError(
        429,
        'RATE_LIMITED',
        'Too many failed login attempts. Please try again later.',
        {
          headers: { 'Retry-After': String(retryAfterSec) },
          details: { retryAfterSec, lockedUntil: bucket.lockedUntil },
        },
      );
    }

    const storedAuth = await loadAuthSetting(db);
    const valid = await verifyAdminPassword(body.password, c.env, storedAuth);

    if (!valid) {
      const updatedBucket = await db
        .insert(loginRateLimits)
        .values({
          bucketKey,
          failCount: 1,
          windowStartAt: nowMs,
          lockedUntil: null,
        })
        .onConflictDoUpdate({
          target: loginRateLimits.bucketKey,
          set: {
            failCount: sql`CASE
              WHEN (${nowMs} - ${loginRateLimits.windowStartAt} >= ${LOGIN_WINDOW_MS})
                OR (${loginRateLimits.lockedUntil} IS NOT NULL AND ${loginRateLimits.lockedUntil} <= ${nowMs})
              THEN 1
              ELSE ${loginRateLimits.failCount} + 1
            END`,
            windowStartAt: sql`CASE
              WHEN (${nowMs} - ${loginRateLimits.windowStartAt} >= ${LOGIN_WINDOW_MS})
                OR (${loginRateLimits.lockedUntil} IS NOT NULL AND ${loginRateLimits.lockedUntil} <= ${nowMs})
              THEN ${nowMs}
              ELSE ${loginRateLimits.windowStartAt}
            END`,
            lockedUntil: sql`CASE
              WHEN (${nowMs} - ${loginRateLimits.windowStartAt} >= ${LOGIN_WINDOW_MS})
                OR (${loginRateLimits.lockedUntil} IS NOT NULL AND ${loginRateLimits.lockedUntil} <= ${nowMs})
              THEN NULL
              WHEN ${loginRateLimits.failCount} + 1 >= ${LOGIN_MAX_FAILURES}
              THEN ${nowMs + LOGIN_LOCKOUT_MS}
              ELSE NULL
            END`,
          },
        })
        .returning()
        .get();

      const nextFailCount = updatedBucket?.failCount ?? 1;
      const isLocked = updatedBucket?.lockedUntil !== null && updatedBucket?.lockedUntil !== undefined;

      await recordAuditLog(db, {
        action: 'auth.login_failed',
        actor: 'anonymous',
        targetType: 'session',
        detail: {
          ipPrefix: toIpPrefix(clientIp),
          failCount: nextFailCount,
          locked: isLocked,
        },
        nowMs,
      });

      throw new ApiError(401, 'INVALID_CREDENTIALS', 'Invalid password', {
        details: {
          remainingAttempts: Math.max(0, LOGIN_MAX_FAILURES - nextFailCount),
          locked: isLocked,
        },
      });
    }

    // Clear rate-limit bucket on successful login
    if (bucket) {
      await db.delete(loginRateLimits).where(eq(loginRateLimits.bucketKey, bucketKey));
    }

    // Opportunistically clean up expired sessions
    await db.delete(adminSessions).where(lte(adminSessions.expiresAt, nowMs));

    const token = generateSessionToken();
    const tokenHash = await sha256Hex(token);
    const sessionId = `sess_${crypto.randomUUID()}`;
    const expiresAt = nowMs + SESSION_MAX_AGE_MS;
    const userAgent = (c.req.header('User-Agent') ?? '').slice(0, 256) || null;

    await db.insert(adminSessions).values({
      id: sessionId,
      tokenHash,
      createdAt: nowMs,
      expiresAt,
      lastSeenAt: nowMs,
      ipPrefix: toIpPrefix(clientIp),
      userAgent,
    });

    await recordAuditLog(db, {
      action: 'auth.login',
      actor: 'admin',
      targetType: 'admin_session',
      targetId: sessionId,
      detail: { ipPrefix: toIpPrefix(clientIp) },
      nowMs,
    });

    c.header('Set-Cookie', buildSessionCookie(token, SESSION_MAX_AGE_SEC));
    return ok(c, {
      actor: 'admin',
      mustChangePassword: storedAuth === null,
      expiresAt,
    });
  });

  app.post('/logout', async (c) => {
    const db = c.get('db');
    const cookieToken = getCookieValue(c.req.header('Cookie'), SESSION_COOKIE_NAME);
    if (cookieToken) {
      const tokenHash = await sha256Hex(cookieToken);
      await db.delete(adminSessions).where(eq(adminSessions.tokenHash, tokenHash));
    }
    c.header('Set-Cookie', buildSessionCookie('', 0));
    return ok(c, { loggedOut: true });
  });

  app.get('/me', async (c) => {
    const auth = c.get('auth');
    if (!auth) {
      throw new ApiError(401, 'UNAUTHORIZED', 'Authentication required');
    }
    const db = c.get('db');
    const cfAccess = await loadCfAccessSetting(db);
    return ok(c, {
      actor: auth.actor,
      method: auth.method,
      email: auth.email ?? null,
      mustChangePassword: auth.mustChangePassword,
      cfAccessMode: cfAccess.mode,
      sessionExpiresAt: auth.sessionExpiresAt ?? null,
    });
  });

  app.post('/password', async (c) => {
    const auth = c.get('auth');
    if (!auth) {
      throw new ApiError(401, 'UNAUTHORIZED', 'Authentication required');
    }
    const db = c.get('db');
    const body = await parseJsonBody(c, ChangePasswordBodySchema);
    const nowMs = Date.now();

    const storedAuth = await loadAuthSetting(db);
    const currentValid = await verifyAdminPassword(body.currentPassword, c.env, storedAuth);
    if (!currentValid) {
      throw new ApiError(400, 'INVALID_CURRENT_PASSWORD', 'Current password is incorrect');
    }

    const hashed = await hashPassword(body.newPassword);
    const nextAuthValue = {
      passwordHash: hashed.hash,
      salt: hashed.salt,
      iterations: hashed.iterations,
      hashVersion: hashed.hashVersion,
      updatedAt: nowMs,
    };

    // Atomically update password hash and revoke ALL active sessions
    await db.batch([
      db
        .insert(appSettings)
        .values({
          key: 'auth',
          valueJson: JSON.stringify(nextAuthValue),
          updatedAt: nowMs,
        })
        .onConflictDoUpdate({
          target: appSettings.key,
          set: {
            valueJson: JSON.stringify(nextAuthValue),
            updatedAt: nowMs,
          },
        }),
      db.delete(adminSessions),
    ]);

    await recordAuditLog(db, {
      action: 'auth.password_changed',
      actor: auth.actor,
      targetType: 'app_settings',
      targetId: 'auth',
      detail: { sessionsRevoked: true, hashVersion: hashed.hashVersion },
      nowMs,
    });

    c.header('Set-Cookie', buildSessionCookie('', 0));
    return ok(c, {
      passwordChanged: true,
      sessionsRevoked: true,
    });
  });

  return app;
}
