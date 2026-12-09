import { desc, eq } from 'drizzle-orm';
import { Hono } from 'hono';
import { z } from 'zod';
import { subscriptions } from '../../db/schema';
import { enqueueDnsRefreshChunks } from '../../queue/handlers';
import { decryptSecret, encryptSecret } from '../../security/crypto';
import { assertSafePublicUrl } from '../../security/ssrf';
import { syncSubscription } from '../../subscriptions/sync';
import {
  ApiError,
  type ApiAppEnv,
  maskUrlSecret,
  ok,
  parseJsonBody,
  recordAuditLog,
} from '../helpers';

const CreateSubscriptionBodySchema = z.object({
  name: z.string().trim().min(1).max(120),
  url: z.string().trim().min(1).max(4096),
  enabled: z.boolean().default(true),
  syncIntervalMin: z.number().int().min(15).max(10_080).default(360),
});

const PatchSubscriptionBodySchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  url: z.string().trim().min(1).max(4096).optional(),
  enabled: z.boolean().optional(),
  syncIntervalMin: z.number().int().min(15).max(10_080).optional(),
});

export async function formatSubscriptionRow(
  row: typeof subscriptions.$inferSelect,
  masterKey: string,
) {
  let urlMasked = '****';
  if (row.urlEncrypted) {
    try {
      const decrypted = await decryptSecret(
        masterKey,
        row.urlEncrypted,
        `subscriptions:${row.id}:url`,
      );
      urlMasked = maskUrlSecret(decrypted);
    } catch {
      urlMasked = '****';
    }
  }

  return {
    id: row.id,
    name: row.name,
    hasUrl: Boolean(row.urlEncrypted),
    hasSecret: Boolean(row.urlEncrypted),
    urlMasked,
    enabled: row.enabled === 1,
    syncIntervalMin: row.syncIntervalMin,
    lastSyncAt: row.lastSyncAt,
    lastSyncStatus: row.lastSyncStatus,
    lastSyncError: row.lastSyncError,
    nodeCount: row.nodeCount,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

export function createSubscriptionsRoutes(): Hono<ApiAppEnv> {
  const app = new Hono<ApiAppEnv>();

  app.get('/', async (c) => {
    const db = c.get('db');
    const rows = await db
      .select()
      .from(subscriptions)
      .orderBy(desc(subscriptions.createdAt))
      .all();

    const items = await Promise.all(
      rows.map((r) => formatSubscriptionRow(r, c.env.APP_MASTER_KEY)),
    );
    return ok(c, { items });
  });

  app.post('/', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const body = await parseJsonBody(c, CreateSubscriptionBodySchema);
    const nowMs = Date.now();

    // Enforce SSRF block on private/loopback/metadata URLs
    assertSafePublicUrl(body.url);

    const id = `sub_${crypto.randomUUID()}`;
    const urlEncrypted = await encryptSecret(
      c.env.APP_MASTER_KEY,
      body.url,
      `subscriptions:${id}:url`,
    );

    const inserted = await db
      .insert(subscriptions)
      .values({
        id,
        name: body.name,
        urlEncrypted,
        enabled: body.enabled ? 1 : 0,
        syncIntervalMin: body.syncIntervalMin,
        nodeCount: 0,
        createdAt: nowMs,
        updatedAt: nowMs,
      })
      .returning()
      .get();

    await recordAuditLog(db, {
      action: 'subscription.created',
      actor: auth.actor,
      targetType: 'subscription',
      targetId: id,
      detail: { name: body.name, urlMasked: maskUrlSecret(body.url) },
      nowMs,
    });

    return ok(c, await formatSubscriptionRow(inserted!, c.env.APP_MASTER_KEY), 201);
  });

  app.patch('/:id', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');
    const body = await parseJsonBody(c, PatchSubscriptionBodySchema);
    const nowMs = Date.now();

    const existing = await db.select().from(subscriptions).where(eq(subscriptions.id, id)).get();
    if (!existing) {
      throw new ApiError(404, 'NOT_FOUND', `Subscription not found: ${id}`);
    }

    let urlEncrypted = existing.urlEncrypted;
    if (body.url !== undefined) {
      assertSafePublicUrl(body.url);
      urlEncrypted = await encryptSecret(
        c.env.APP_MASTER_KEY,
        body.url,
        `subscriptions:${id}:url`,
      );
    }

    const updated = await db
      .update(subscriptions)
      .set({
        name: body.name ?? existing.name,
        urlEncrypted,
        enabled: body.enabled !== undefined ? (body.enabled ? 1 : 0) : existing.enabled,
        syncIntervalMin: body.syncIntervalMin ?? existing.syncIntervalMin,
        updatedAt: nowMs,
      })
      .where(eq(subscriptions.id, id))
      .returning()
      .get();

    await recordAuditLog(db, {
      action: 'subscription.updated',
      actor: auth.actor,
      targetType: 'subscription',
      targetId: id,
      detail: { name: updated!.name, urlUpdated: body.url !== undefined },
      nowMs,
    });

    return ok(c, await formatSubscriptionRow(updated!, c.env.APP_MASTER_KEY));
  });

  app.delete('/:id', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');

    const deleted = await db
      .delete(subscriptions)
      .where(eq(subscriptions.id, id))
      .returning({ id: subscriptions.id })
      .get();
    if (!deleted) {
      throw new ApiError(404, 'NOT_FOUND', `Subscription not found: ${id}`);
    }

    await recordAuditLog(db, {
      action: 'subscription.deleted',
      actor: auth.actor,
      targetType: 'subscription',
      targetId: id,
    });

    return ok(c, { deleted: true, id });
  });

  app.post('/:id/sync', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');

    const existing = await db
      .select({ id: subscriptions.id })
      .from(subscriptions)
      .where(eq(subscriptions.id, id))
      .get();
    if (!existing) {
      throw new ApiError(404, 'NOT_FOUND', `Subscription not found: ${id}`);
    }

    const result = await syncSubscription(db, c.env, id);
    if (c.env.CHECK_QUEUE && result.addedDomainTargets.length > 0) {
      await enqueueDnsRefreshChunks(c.env.CHECK_QUEUE, result.addedDomainTargets);
    }

    await recordAuditLog(db, {
      action: 'subscription.synced',
      actor: auth.actor,
      targetType: 'subscription',
      targetId: id,
      detail: {
        status: result.status,
        nodeCount: result.nodeCount,
        addedCount: result.addedCount,
        updatedCount: result.updatedCount,
      },
    });

    return ok(c, result);
  });

  return app;
}
