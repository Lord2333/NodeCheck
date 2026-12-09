import { applyD1Migrations } from 'cloudflare:test';
import { env } from 'cloudflare:workers';

export async function applyInitialMigration(db: D1Database): Promise<void> {
  const migrations = env.TEST_MIGRATIONS ?? [];
  if (migrations.length === 0) {
    throw new Error('Missing D1 migrations: expected migrations/0001_init.sql');
  }
  await applyD1Migrations(db, migrations);
}
