import { apiApp } from './api/app';
import { handleCheckQueueBatch, handleDlqBatch, type QueuePayload } from './queue/consumer';
import { runMinuteTick } from './scheduler/tick';

export default {
  async fetch(request: Request, env: Cloudflare.Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/api' || url.pathname.startsWith('/api/')) {
      return apiApp.fetch(request, env, ctx);
    }

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return Response.json(
      { ok: false, error: { code: 'NOT_FOUND', message: 'Not found' } },
      { status: 404 },
    );
  },

  async scheduled(
    controller: ScheduledController,
    env: Cloudflare.Env,
    _ctx: ExecutionContext,
  ): Promise<void> {
    const scheduledTime = Math.max(controller.scheduledTime || 0, Date.now());
    await runMinuteTick(env, scheduledTime);
  },

  async queue(
    batch: MessageBatch<unknown>,
    env: Cloudflare.Env,
    _ctx: ExecutionContext,
  ): Promise<void> {
    const queueName = (batch.queue ?? '').toLowerCase();
    if (queueName === 'nodecheck-dlq' || queueName.includes('dlq')) {
      await handleDlqBatch(batch as MessageBatch<QueuePayload>, env);
      return;
    }
    await handleCheckQueueBatch(batch as MessageBatch<QueuePayload>, env);
  },
} satisfies ExportedHandler<Cloudflare.Env>;
