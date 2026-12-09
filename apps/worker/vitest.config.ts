import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { cloudflareTest, readD1Migrations } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const migrationsPath = path.resolve(__dirname, '../../migrations');

export default defineConfig(async () => {
  const migrations = existsSync(migrationsPath) ? await readD1Migrations(migrationsPath) : [];

  return {
    plugins: [
      cloudflareTest({
        config: '../../cloudflare.config.ts',
        miniflare: {
          bindings: {
            TEST_MIGRATIONS: migrations,
            APP_MASTER_KEY: 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=',
            INIT_ADMIN_PASSWORD: 'test-init-admin-password',
          },
        },
      }),
    ],
  };
});
