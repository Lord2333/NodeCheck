import { and, eq } from 'drizzle-orm';
import { createDb } from '../db/client';
import { checkBatches, dlqMessages } from '../db/schema';
import { createLogger, redactSensitive } from '../security/redact';
import {
  dispatchQueueMessage,
  estimateQueueMessageSubrequests,
  isSubrequestLimitError,
  isTerminalBatchStatus,
  MAX_EFFECTIVE_SUBREQUESTS_PER_CHUNK,
  parseQueuePayload,
  sanitizeErrorMessage,
  type EngineExecutionOptions,
  type QueueDnsRefreshPayload,
  type QueueFinalizeBatchPayload,
  type QueueNotifyPayload,
  type QueuePayload,
  type QueuePollChunkPayload,
  type QueueSubmitChunkPayload,
} from './handlers';

export type {
  EngineExecutionOptions,
  QueueDnsRefreshPayload,
  QueueFinalizeBatchPayload,
  QueueNotifyPayload,
  QueuePayload,
  QueuePollChunkPayload,
  QueueSubmitChunkPayload,
};

export interface ReplayDlqResult {
  action: 'replayed' | 'rejected_immutable';
  newBatchId?: string;
}

const SUBREQUEST_DEFER_DELAY_SEC = 10;
const defaultLogger = createLogger('queue.consumer');

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Cloudflare Queues consumer for `CHECK_QUEUE` (`nodecheck-check-queue`).
 * Processes each message independently with explicit per-message `ack()` / `retry()`, while
 * tracking invocation-wide estimated external subrequests across `batch.messages` to stay
 * safely below Cloudflare Workers Free's 50-subrequest ceiling.
 */
export async function handleCheckQueueBatch(
  batch: MessageBatch<QueuePayload>,
  env: Cloudflare.Env,
  opts?: EngineExecutionOptions,
): Promise<void> {
  const db = createDb(env.DB);
  const logger = opts?.logger ?? defaultLogger;
  const nowMs = opts?.nowMs ?? Date.now();
  let usedSubrequests = 0;

  for (const message of batch.messages) {
    let estimatedSubrequests = 0;
    try {
      const payload = parseQueuePayload(message.body);
      if (!payload) {
        throw new Error('Malformed queue message payload');
      }

      estimatedSubrequests = await estimateQueueMessageSubrequests(db, payload, nowMs);
      if (
        estimatedSubrequests > 0 &&
        usedSubrequests > 0 &&
        usedSubrequests + estimatedSubrequests > MAX_EFFECTIVE_SUBREQUESTS_PER_CHUNK
      ) {
        logger.info('Deferring CHECK_QUEUE message to stay within Workers subrequest budget', {
          messageId: message.id,
          payloadType: payload.type,
          batchId: 'batchId' in payload ? payload.batchId : null,
          usedSubrequests,
          estimatedSubrequests,
          budget: MAX_EFFECTIVE_SUBREQUESTS_PER_CHUNK,
          delaySeconds: SUBREQUEST_DEFER_DELAY_SEC,
        });
        message.retry({ delaySeconds: SUBREQUEST_DEFER_DELAY_SEC });
        continue;
      }

      await dispatchQueueMessage(env, payload, opts);
      usedSubrequests += estimatedSubrequests;
      message.ack();
    } catch (err) {
      if (isSubrequestLimitError(err)) {
        usedSubrequests = MAX_EFFECTIVE_SUBREQUESTS_PER_CHUNK;
        logger.warn('CHECK_QUEUE message hit Workers subrequest limit; deferring retry', {
          messageId: message.id,
          attempts: message.attempts,
          delaySeconds: SUBREQUEST_DEFER_DELAY_SEC,
          error: sanitizeErrorMessage(err),
        });
        message.retry({ delaySeconds: SUBREQUEST_DEFER_DELAY_SEC });
        continue;
      }

      usedSubrequests += estimatedSubrequests;
      logger.error('CHECK_QUEUE message failed; requesting retry', {
        messageId: message.id,
        attempts: message.attempts,
        error: sanitizeErrorMessage(err),
        body: redactSensitive(message.body),
      });
      message.retry();
    }
  }
}

/**
 * Cloudflare Queues consumer for `CHECK_DLQ` (`nodecheck-dlq`).
 * Persists dead-lettered messages into D1 `dlq_messages` (`status = 'pending'`) and acks.
 * NEVER auto-replays messages into `CHECK_QUEUE`.
 */
export async function handleDlqBatch(
  batch: MessageBatch<QueuePayload>,
  env: Cloudflare.Env,
  opts?: EngineExecutionOptions,
): Promise<void> {
  const db = createDb(env.DB);
  const logger = opts?.logger ?? defaultLogger;
  const nowMs = opts?.nowMs ?? Date.now();

  for (const message of batch.messages) {
    try {
      const body = message.body;
      const bodyObj = isPlainObject(body) ? body : null;
      const messageType =
        bodyObj && typeof bodyObj.type === 'string' && bodyObj.type.trim().length > 0
          ? bodyObj.type.trim()
          : 'unknown';
      const batchId =
        bodyObj && typeof bodyObj.batchId === 'string' && bodyObj.batchId.trim().length > 0
          ? bodyObj.batchId.trim()
          : null;
      const rawError =
        bodyObj && typeof bodyObj.errorSummary === 'string'
          ? bodyObj.errorSummary
          : `Dead-lettered from ${batch.queue || 'CHECK_QUEUE'} after ${message.attempts ?? 1} attempt(s)`;

      const safePayload = redactSensitive(body);
      const payloadJson = JSON.stringify(safePayload ?? null);

      await db.insert(dlqMessages).values({
        id: `dlq_${crypto.randomUUID()}`,
        messageType,
        batchId,
        payloadJson,
        errorSummary: sanitizeErrorMessage(rawError),
        status: 'pending',
        receivedAt: nowMs,
        handledAt: null,
      });

      message.ack();
    } catch (err) {
      logger.error('Failed to persist DLQ message into D1; requesting retry', {
        messageId: message.id,
        error: sanitizeErrorMessage(err),
      });
      message.retry();
    }
  }
}

/**
 * Safely replays a persisted DLQ message according to Spec Section 9.3 immutable-batch rules:
 * - `queue_submit_chunk` / `queue_poll_chunk`: ALWAYS rejected (`rejected_immutable`).
 * - `queue_finalize_batch`: allowed ONLY if target batch is still `queued` or `running`.
 * - `queue_notify`: always replayable while `pending`.
 */
export async function replayDlqMessage(
  env: Cloudflare.Env,
  dlqId: string,
  opts?: EngineExecutionOptions,
): Promise<ReplayDlqResult> {
  const db = createDb(env.DB);
  const nowMs = opts?.nowMs ?? Date.now();

  const dlqRow = await db.select().from(dlqMessages).where(eq(dlqMessages.id, dlqId)).get();
  if (!dlqRow) {
    throw new Error(`DLQ message not found: ${dlqId}`);
  }

  // Strictly forbid replaying submit/poll messages into an existing batch (prevents duplicate billing & expired results)
  if (
    dlqRow.messageType === 'queue_submit_chunk' ||
    dlqRow.messageType === 'queue_poll_chunk'
  ) {
    return { action: 'rejected_immutable' };
  }

  if (dlqRow.status !== 'pending') {
    return { action: 'rejected_immutable' };
  }

  let parsedRaw: unknown;
  try {
    parsedRaw = JSON.parse(dlqRow.payloadJson);
  } catch {
    return { action: 'rejected_immutable' };
  }

  const payload = parseQueuePayload(parsedRaw);
  if (!payload || payload.type !== dlqRow.messageType) {
    return { action: 'rejected_immutable' };
  }

  if (payload.type === 'queue_finalize_batch') {
    const targetBatchId = dlqRow.batchId ?? payload.batchId;
    const batchRow = await db
      .select()
      .from(checkBatches)
      .where(eq(checkBatches.id, targetBatchId))
      .get();

    if (!batchRow || isTerminalBatchStatus(batchRow.status)) {
      return { action: 'rejected_immutable' };
    }

    // Atomically claim the DLQ row before sending to CHECK_QUEUE to prevent double replay
    const claimedDlq = await db
      .update(dlqMessages)
      .set({ status: 'replayed', handledAt: nowMs })
      .where(and(eq(dlqMessages.id, dlqId), eq(dlqMessages.status, 'pending')))
      .returning({ id: dlqMessages.id })
      .get();
    if (!claimedDlq) {
      return { action: 'rejected_immutable' };
    }

    // If a previous finalize crashed mid-finalization, unlock `finalizing` -> `block_diagnose_aux`
    // (Spec §3 terminal pre-finalize stage) so replaying queue_finalize_batch proceeds directly
    // into finalization without re-triggering review, control, or block_diagnose_*.
    if (batchRow.currentStage === 'finalizing') {
      await db
        .update(checkBatches)
        .set({ currentStage: 'block_diagnose_aux' })
        .where(
          and(
            eq(checkBatches.id, batchRow.id),
            eq(checkBatches.currentStage, 'finalizing'),
          ),
        );
    }

    try {
      await env.CHECK_QUEUE.send(payload);
    } catch (err) {
      await db
        .update(dlqMessages)
        .set({ status: 'pending', handledAt: null })
        .where(eq(dlqMessages.id, dlqId));
      throw err;
    }

    return { action: 'replayed' };
  }

  if (dlqRow.messageType === 'queue_notify' || dlqRow.messageType === 'queue_dns_refresh') {
    const claimedDlq = await db
      .update(dlqMessages)
      .set({ status: 'replayed', handledAt: nowMs })
      .where(and(eq(dlqMessages.id, dlqId), eq(dlqMessages.status, 'pending')))
      .returning({ id: dlqMessages.id })
      .get();
    if (!claimedDlq) {
      return { action: 'rejected_immutable' };
    }

    try {
      await env.CHECK_QUEUE.send(payload);
    } catch (err) {
      await db
        .update(dlqMessages)
        .set({ status: 'pending', handledAt: null })
        .where(eq(dlqMessages.id, dlqId));
      throw err;
    }

    return { action: 'replayed' };
  }

  return { action: 'rejected_immutable' };
}
