/// <reference types="@cloudflare/workers-types" />
/// <reference types="@cloudflare/vitest-plugin/types" />

import type { D1Migration } from '@cloudflare/vitest-plugin';

declare global {
  namespace Cloudflare {
    interface Env {
      DB: D1Database;
      CHECK_QUEUE: Queue;
      CHECK_DLQ: Queue;
      ASSETS?: Fetcher;
      SEND_EMAIL?: { send(message: unknown): Promise<void> };
      ARCHIVE_BUCKET?: R2Bucket;
      APP_MASTER_KEY: string;
      INIT_ADMIN_PASSWORD: string;
      TEST_MIGRATIONS?: D1Migration[];
    }
  }
}

export {};
