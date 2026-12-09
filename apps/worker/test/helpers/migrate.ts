import { applyD1Migrations } from 'cloudflare:test';
import { env } from 'cloudflare:workers';

function getMigrations() {
  const migrations = env.TEST_MIGRATIONS ?? [];
  if (migrations.length === 0) {
    throw new Error('Missing D1 migrations: expected migrations/0001_init.sql');
  }
  return migrations;
}

export async function applyMigration0001Only(db: D1Database): Promise<void> {
  const migrations = getMigrations();
  const m0001 = migrations.find((m) => m.name.startsWith('0001_'));
  if (!m0001) {
    throw new Error('Missing D1 migration: expected migrations/0001_init.sql');
  }
  await applyD1Migrations(db, [m0001]);
}

export async function applyMigration0002(db: D1Database): Promise<void> {
  const migrations = getMigrations();
  const m0002 = migrations.find((m) => m.name.startsWith('0002_'));
  if (!m0002) {
    throw new Error(
      'Missing D1 migration: expected migrations/0002_v021_gfw_ipv6_dashboard.sql',
    );
  }
  await applyD1Migrations(db, [m0002]);
}

export async function applyInitialMigration(db: D1Database): Promise<void> {
  const migrations = getMigrations();
  const has0001 = migrations.some((m) => m.name.startsWith('0001_'));
  const has0002 = migrations.some((m) => m.name.startsWith('0002_'));
  if (!has0001 || !has0002) {
    throw new Error(
      'Missing D1 migrations: expected both 0001_init.sql and 0002_v021_gfw_ipv6_dashboard.sql',
    );
  }
  await applyD1Migrations(db, migrations);
}
