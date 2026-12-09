import { and, desc, eq, sql } from 'drizzle-orm';
import { Hono } from 'hono';
import { z } from 'zod';
import { dlqMessages } from '../../db/schema';
import { replayDlqMessage } from '../../queue/consumer';
import { redactSensitive } from '../../security/redact';
import {
  ApiError,
  type ApiAppEnv,
  ok,
  parseJsonSafe,
  parseQuery,
  recordAuditLog,
} from '../helpers';

const ListDlqQuerySchema = z.object({
  status: z.enum(['pending', 'replayed', 'dismissed']).optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  offset: z.coerce.number().int().min(0).default(0),
});

export function createDlqRoutes(): Hono<ApiAppEnv> {
  const app = new Hono<ApiAppEnv>();

  app.get('/', async (c) => {
    const db = c.get('db');
    const q = parseQuery(c, ListDlqQuerySchema);

    const whereClause = q.status ? eq(dlqMessages.status, q.status) : undefined;

    const [countRow, rows] = await Promise.all([
      db
        .select({ total: sql<number>`COUNT(*)` })
        .from(dlqMessages)
        .where(whereClause)
        .get(),
      db
        .select()
        .from(dlqMessages)
        .where(whereClause)
        .orderBy(desc(dlqMessages.receivedAt))
        .limit(q.limit)
        .offset(q.offset)
        .all(),
    ]);

    const items = rows.map((row) => ({
      id: row.id,
      messageType: row.messageType,
      batchId: row.batchId,
      payload: redactSensitive(parseJsonSafe(row.payloadJson, null)),
      errorSummary: row.errorSummary,
      status: row.status,
      canReplay:
        row.status === 'pending' &&
        (row.messageType === 'queue_notify' || row.messageType === 'queue_finalize_batch'),
      receivedAt: row.receivedAt,
      handledAt: row.handledAt,
    }));

    return ok(c, {
      total: Number(countRow?.total ?? 0),
      limit: q.limit,
      offset: q.offset,
      items,
    });
  });

  app.post('/:id/replay', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');

    const existing = await db.select().from(dlqMessages).where(eq(dlqMessages.id, id)).get();
    if (!existing) {
      throw new ApiError(404, 'NOT_FOUND', `DLQ message not found: ${id}`);
    }

    const result = await replayDlqMessage(c.env, id);
    if (result.action === 'rejected_immutable') {
      throw new ApiError(
        409,
        'DLQ_REPLAY_REJECTED',
        'Cannot replay this DLQ message into an existing or terminal batch; dismiss it or trigger a new manual check.',
        { details: result },
      );
    }

    await recordAuditLog(db, {
      action: 'dlq.replayed',
      actor: auth.actor,
      targetType: 'dlq_message',
      targetId: id,
      detail: { messageType: existing.messageType, batchId: existing.batchId },
    });

    return ok(c, {
      id,
      action: result.action,
      ...(result.newBatchId ? { newBatchId: result.newBatchId } : {}),
    });
  });

  app.post('/:id/dismiss', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');
    const nowMs = Date.now();

    const updated = await db
      .update(dlqMessages)
      .set({
        status: 'dismissed',
        handledAt: nowMs,
      })
      .where(and(eq(dlqMessages.id, id), eq(dlqMessages.status, 'pending')))
      .returning()
      .get();

    if (!updated) {
      const existing = await db.select().from(dlqMessages).where(eq(dlqMessages.id, id)).get();
      if (!existing) {
        throw new ApiError(404, 'NOT_FOUND', `DLQ message not found: ${id}`);
      }
      if (existing.status === 'replayed') {
        throw new ApiError(409, 'DLQ_ALREADY_REPLAYED', 'DLQ message has already been replayed');
      }
      throw new ApiError(
        409,
        'DLQ_ALREADY_DISMISSED',
        `DLQ message has already been ${existing.status}`,
      );
    }

    await recordAuditLog(db, {
      action: 'dlq.dismissed',
      actor: auth.actor,
      targetType: 'dlq_message',
      targetId: id,
      detail: { messageType: updated.messageType, batchId: updated.batchId },
      nowMs,
    });

    return ok(c, {
      id,
      status: 'dismissed',
      handledAt: nowMs,
    });
  });

  return app;
}
