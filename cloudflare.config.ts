import { bindings, defineConfig, triggers } from 'cf/config';

export function createNodeCheckConfig(entrypoint: string) {
  return defineConfig({
    worker: {
      name: 'nodecheck',
      entrypoint,
      compatibilityDate: '2026-12-06',
      assets: {
        notFoundHandling: 'single-page-application',
        runWorkerFirst: ['/api/*'],
      },
      observability: {
        enabled: true,
        redactQueryString: true,
        logs: {
          enabled: true,
        },
        traces: {
          enabled: true,
        },
      },
      triggers: [
        triggers.scheduled({ schedule: '* * * * *' }),
        triggers.queue({
          name: 'nodecheck-check-queue',
          maxBatchSize: 5,
          maxRetries: 3,
          deadLetterQueue: 'nodecheck-dlq',
        }),
        triggers.queue({
          name: 'nodecheck-dlq',
          maxBatchSize: 10,
          maxRetries: 1,
        }),
      ],
      env: {
        DB: bindings.d1({ name: 'nodecheck-db' }),
        CHECK_QUEUE: bindings.queue({ name: 'nodecheck-check-queue' }),
        CHECK_DLQ: bindings.queue({ name: 'nodecheck-dlq' }),
        ASSETS: bindings.assets(),
        APP_MASTER_KEY: bindings.secret(),
        INIT_ADMIN_PASSWORD: bindings.secret(),
      },
    },
  });
}

export default createNodeCheckConfig('./apps/worker/src/index.ts');
