import { PollingConfigSchema, StagesConfigSchema, ThresholdsSchema } from '@nodecheck/shared';
import { env } from 'cloudflare:workers';
import { eq } from 'drizzle-orm';
import { getTableConfig, type SQLiteTable } from 'drizzle-orm/sqlite-core';
import { describe, expect, it } from 'vitest';
import { createDb } from '../src/db/client';
import * as schema from '../src/db/schema';
import { appSettings, checkBatches, checkPlans, nodes, probeObservations } from '../src/db/schema';
import {
  applyInitialMigration,
  applyMigration0001Only,
  applyMigration0002,
} from './helpers/migrate';

const REQUIRED_TABLES = [
  'app_settings',
  'admin_sessions',
  'login_rate_limits',
  'audit_logs',
  'subscriptions',
  'nodes',
  'subscription_nodes',
  'provider_accounts',
  'self_hosted_agents',
  'probe_catalog_cache',
  'check_plans',
  'check_batches',
  'check_tasks',
  'probe_observations',
  'node_plan_states',
  'node_current_states',
  'node_batch_summaries',
  'node_daily_stats',
  'notification_channels',
  'notification_policies',
  'outbox_events',
  'notification_logs',
  'dlq_messages',
] as const;

describe('D1 0001_init migration', () => {
  it('creates all 23 domain tables and enforces index cap (<= 2) on probe_observations and check_tasks', async () => {
    await applyInitialMigration(env.DB);

    const tables = await env.DB.prepare(
      "SELECT name FROM sqlite_master WHERE type='table'",
    ).all<{ name: string }>();
    const names = new Set(tables.results.map((r) => r.name));

    for (const required of REQUIRED_TABLES) {
      expect(names.has(required), `missing table ${required}`).toBe(true);
    }

    const obsIdx = await env.DB.prepare(
      "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='probe_observations' AND name NOT LIKE 'sqlite_%'",
    ).all<{ name: string }>();
    expect(obsIdx.results.length).toBeLessThanOrEqual(2);
    expect(obsIdx.results.map((r) => r.name).sort()).toEqual([
      'idx_obs_batch_target',
      'idx_obs_observed_at',
    ]);

    const taskIdx = await env.DB.prepare(
      "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='check_tasks' AND name NOT LIKE 'sqlite_%'",
    ).all<{ name: string }>();
    expect(taskIdx.results.length).toBeLessThanOrEqual(2);
    expect(taskIdx.results.map((r) => r.name).sort()).toEqual([
      'idx_tasks_batch_stage',
      'idx_tasks_poll_due',
    ]);
  });

  it('enforces UNIQUE(plan_id, scheduled_for_utc) on check_batches and UNIQUE(idempotency_key) on check_tasks', async () => {
    await applyInitialMigration(env.DB);
    const now = 1765000000000;

    await env.DB.prepare(
      `INSERT INTO check_plans (
        id, name, target_selector_json, cron_expr, stages_config_json,
        polling_config_json, thresholds_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind('plan_1', 'Hourly Plan', '{"mode":"all"}', '0 * * * *', '{}', '{}', '{}', now, now)
      .run();

    await env.DB.prepare(
      `INSERT INTO check_batches (
        id, plan_id, trigger_type, scheduled_for_utc, status, rule_version,
        snapshot_json, deadline_at, started_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind('batch_1', 'plan_1', 'schedule', now, 'queued', 'v1.0', '{}', now + 300_000, now)
      .run();

    await expect(
      env.DB.prepare(
        `INSERT INTO check_batches (
          id, plan_id, trigger_type, scheduled_for_utc, status, rule_version,
          snapshot_json, deadline_at, started_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind('batch_2', 'plan_1', 'schedule', now, 'queued', 'v1.0', '{}', now + 300_000, now)
        .run(),
    ).rejects.toThrow(/UNIQUE/i);

    await env.DB.prepare(
      `INSERT INTO check_tasks (
        id, batch_id, provider_account_id, target_key, check_type, phase,
        target_host, target_port, probe_selection_json, idempotency_key,
        stage, deadline_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        'task_1',
        'batch_1',
        'prov_1',
        'example.com:443',
        'tcping',
        'primary',
        'example.com',
        443,
        '{}',
        'idem-key-1',
        'pending_submit',
        now + 300_000,
        now,
      )
      .run();

    await expect(
      env.DB.prepare(
        `INSERT INTO check_tasks (
          id, batch_id, provider_account_id, target_key, check_type, phase,
          target_host, target_port, probe_selection_json, idempotency_key,
          stage, deadline_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(
          'task_2',
          'batch_1',
          'prov_1',
          'example.com:443',
          'tcping',
          'primary',
          'example.com',
          443,
          '{}',
          'idem-key-1',
          'pending_submit',
          now + 300_000,
          now,
        )
        .run(),
    ).rejects.toThrow(/UNIQUE/i);
  });

  it('supports Drizzle queries through createDb(env.DB)', async () => {
    await applyInitialMigration(env.DB);
    const db = createDb(env.DB);
    const now = 1765000001000;

    await db.insert(appSettings).values({
      key: 'runtime',
      valueJson: JSON.stringify({ defaultTimezone: 'Asia/Shanghai' }),
      updatedAt: now,
    });

    const setting = await db
      .select()
      .from(appSettings)
      .where(eq(appSettings.key, 'runtime'))
      .get();
    expect(setting?.key).toBe('runtime');

    await db.insert(nodes).values({
      id: 'node_1',
      name: 'HK-01',
      host: 'hk.example.com',
      port: 443,
      sni: 'hk.example.com',
      endpointKey: 'hk.example.com:443',
      identityKey: 'hk.example.com:443|hk.example.com|tcp',
      transportFamily: 'tcp',
      protocolHint: 'vless',
      probeCapability: 'tcp_supported',
      sourceType: 'manual',
      createdAt: now,
      updatedAt: now,
    });

    await db.insert(checkPlans).values({
      id: 'plan_drizzle',
      name: 'Drizzle Plan',
      targetSelectorJson: '{"mode":"all"}',
      cronExpr: '*/15 * * * *',
      stagesConfigJson: JSON.stringify(StagesConfigSchema.parse({})),
      pollingConfigJson: JSON.stringify(PollingConfigSchema.parse({})),
      thresholdsJson: JSON.stringify(ThresholdsSchema.parse({})),
      createdAt: now,
      updatedAt: now,
    });

    await db.insert(checkBatches).values({
      id: 'batch_drizzle',
      planId: 'plan_drizzle',
      triggerType: 'manual_plan',
      scheduledForUtc: now,
      status: 'running',
      ruleVersion: 'v1.0',
      snapshotJson: '{}',
      deadlineAt: now + 300_000,
      startedAt: now,
    });

    await db.insert(probeObservations).values({
      id: 'obs_1',
      batchId: 'batch_drizzle',
      taskId: 'task_drizzle',
      targetKey: 'hk.example.com:443',
      providerAccountId: 'prov_globalping',
      providerType: 'globalping',
      checkType: 'tcping',
      probeCode: 'gp-us-1',
      probeGroup: 'overseas',
      ipVersion: 4,
      resolvedIp: '1.2.3.4',
      success: 1,
      rttAvgMs: 42.5,
      errorClass: 'none',
      observedAt: now,
    });

    const obs = await db
      .select()
      .from(probeObservations)
      .where(eq(probeObservations.id, 'obs_1'))
      .get();
    expect(obs).toMatchObject({
      id: 'obs_1',
      connectedIpKnown: 1,
      success: 1,
      rttAvgMs: 42.5,
    });
  });

  it('mirrors all 23 SQL tables, columns, nullability, and indexes in Drizzle schema.ts', async () => {
    await applyInitialMigration(env.DB);

    const drizzleTables = Object.values(schema) as SQLiteTable[];
    expect(drizzleTables).toHaveLength(23);

    const drizzleTableNames = drizzleTables.map((table) => getTableConfig(table).name).sort();
    expect(drizzleTableNames).toEqual([...REQUIRED_TABLES].sort());

    for (const table of drizzleTables) {
      const cfg = getTableConfig(table);

      const pragmaCols = await env.DB.prepare(`PRAGMA table_info(${cfg.name})`).all<{
        name: string;
        notnull: number;
        pk: number;
      }>();
      const sqlColsByName = new Map(pragmaCols.results.map((c) => [c.name, c]));

      expect(
        cfg.columns.map((c) => c.name),
        `column mismatch on table ${cfg.name}`,
      ).toEqual(pragmaCols.results.map((c) => c.name));

      for (const col of cfg.columns) {
        const sqlCol = sqlColsByName.get(col.name);
        expect(sqlCol, `missing SQL column ${cfg.name}.${col.name}`).toBeDefined();
        if (sqlCol && sqlCol.pk === 0) {
          expect(
            Boolean(sqlCol.notnull),
            `nullability mismatch on ${cfg.name}.${col.name}`,
          ).toBe(col.notNull);
        }
      }

      const sqlIndexes = await env.DB.prepare(
        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name=? AND name NOT LIKE 'sqlite_%'",
      )
        .bind(cfg.name)
        .all<{ name: string }>();

      expect(
        cfg.indexes.map((idx) => idx.config.name).sort(),
        `index mismatch on table ${cfg.name}`,
      ).toEqual(sqlIndexes.results.map((r) => r.name).sort());
    }
  });

  it('applies 0002 migration cleanly on top of seeded 0001 rows, converts legacy suspected_cross_border_restricted to gfw_blocked, backfills literal IPv4/IPv6 nodes, and keeps <= 2 indexes on high-write tables', async () => {
    // Drop all tables in reverse FK dependency order (children before parents) + d1_migrations
    const dropOrder = [...[...REQUIRED_TABLES].reverse(), 'd1_migrations'];
    for (const tableName of dropOrder) {
      await env.DB.prepare(`DROP TABLE IF EXISTS "${tableName}"`).run();
    }

    await applyMigration0001Only(env.DB);
    const now = 1765000002000;

    // Verify 0002 columns do not exist yet before applying 0002
    const preCols = await env.DB.prepare('PRAGMA table_info(nodes)').all<{ name: string }>();
    expect(preCols.results.map((c) => c.name)).not.toContain('detected_ip_protocol');

    // Seed legacy 0001 nodes: literal IPv6, literal IPv4, and domain
    await env.DB.prepare(
      `INSERT INTO nodes (
        id, name, host, port, sni, endpoint_key, identity_key,
        transport_family, protocol_hint, probe_capability, source_type,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        'n_v6',
        'HK-V6',
        '2001:db8::1',
        443,
        null,
        '2001:db8::1:443',
        '2001:db8::1:443||tcp',
        'tcp',
        'vless',
        'tcp_supported',
        'manual',
        now,
        now,
      )
      .run();

    await env.DB.prepare(
      `INSERT INTO nodes (
        id, name, host, port, sni, endpoint_key, identity_key,
        transport_family, protocol_hint, probe_capability, source_type,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        'n_v4',
        'US-V4',
        '1.2.3.4',
        443,
        null,
        '1.2.3.4:443',
        '1.2.3.4:443||tcp',
        'tcp',
        'trojan',
        'tcp_supported',
        'manual',
        now,
        now,
      )
      .run();

    await env.DB.prepare(
      `INSERT INTO nodes (
        id, name, host, port, sni, endpoint_key, identity_key,
        transport_family, protocol_hint, probe_capability, source_type,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        'n_dom',
        'JP-Domain',
        'jp.example.com',
        443,
        null,
        'jp.example.com:443',
        'jp.example.com:443||tcp',
        'tcp',
        'trojan',
        'tcp_supported',
        'manual',
        now,
        now,
      )
      .run();

    await env.DB.prepare(
      `INSERT INTO check_plans (
        id, name, target_selector_json, cron_expr, stages_config_json,
        polling_config_json, thresholds_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind('plan_legacy', 'Legacy Plan', '{"mode":"all"}', '0 * * * *', '{}', '{}', '{}', now, now)
      .run();

    await env.DB.prepare(
      `INSERT INTO check_batches (
        id, plan_id, trigger_type, scheduled_for_utc, status, rule_version,
        snapshot_json, deadline_at, started_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind('batch_legacy', 'plan_legacy', 'schedule', now, 'completed', 'v1.0', '{}', now + 300_000, now)
      .run();

    await env.DB.prepare(
      `INSERT INTO check_tasks (
        id, batch_id, provider_account_id, target_key, check_type, phase,
        target_host, target_port, probe_selection_json, idempotency_key,
        stage, deadline_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        'task_legacy',
        'batch_legacy',
        'prov_1',
        '1.2.3.4:443',
        'tcping',
        'primary',
        '1.2.3.4',
        443,
        '{}',
        'idem_legacy',
        'completed',
        now + 300_000,
        now,
      )
      .run();

    await env.DB.prepare(
      `INSERT INTO node_plan_states (
        node_id, plan_id, status, raw_candidate_status, last_batch_id, last_checked_at
      ) VALUES (?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        'n_v4',
        'plan_legacy',
        'suspected_cross_border_restricted',
        'suspected_cross_border_restricted',
        'batch_legacy',
        now,
      )
      .run();

    await env.DB.prepare(
      `INSERT INTO node_current_states (
        node_id, status, source_plan_id, last_batch_id, last_checked_at
      ) VALUES (?, ?, ?, ?, ?)`,
    )
      .bind('n_v4', 'suspected_cross_border_restricted', 'plan_legacy', 'batch_legacy', now)
      .run();

    await env.DB.prepare(
      `INSERT INTO node_batch_summaries (
        id, batch_id, plan_id, node_id, status, rule_version, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        'nbs_legacy',
        'batch_legacy',
        'plan_legacy',
        'n_v4',
        'suspected_cross_border_restricted',
        'v1.0',
        now,
      )
      .run();

    // Run 0002 incremental migration on top of seeded 0001 database
    await applyMigration0002(env.DB);

    const planState = await env.DB.prepare(
      'SELECT status, raw_candidate_status, gfw_block_scope, remediation_hint FROM node_plan_states WHERE node_id = ?',
    )
      .bind('n_v4')
      .first<{
        status: string;
        raw_candidate_status: string;
        gfw_block_scope: string;
        remediation_hint: string | null;
      }>();
    expect(planState).toEqual({
      status: 'gfw_blocked',
      raw_candidate_status: 'gfw_blocked',
      gfw_block_scope: 'none',
      remediation_hint: null,
    });

    const currentState = await env.DB.prepare(
      'SELECT status, gfw_block_scope, remediation_hint FROM node_current_states WHERE node_id = ?',
    )
      .bind('n_v4')
      .first<{ status: string; gfw_block_scope: string; remediation_hint: string | null }>();
    expect(currentState).toEqual({
      status: 'gfw_blocked',
      gfw_block_scope: 'none',
      remediation_hint: null,
    });

    const summaryRow = await env.DB.prepare(
      'SELECT status, gfw_block_scope, remediation_hint FROM node_batch_summaries WHERE id = ?',
    )
      .bind('nbs_legacy')
      .first<{ status: string; gfw_block_scope: string; remediation_hint: string | null }>();
    expect(summaryRow).toEqual({
      status: 'gfw_blocked',
      gfw_block_scope: 'none',
      remediation_hint: null,
    });

    const nodeRows = await env.DB.prepare(
      `SELECT id, ip_version_override, detected_ip_protocol, ip_protocol_source,
              dns_resolved_ipv4_json, dns_resolved_ipv6_json, dns_checked_at,
              dns_ttl_expires_at, dns_conflict_warning, aux_diagnostic_ports_json
       FROM nodes ORDER BY id`,
    ).all<{
      id: string;
      ip_version_override: string;
      detected_ip_protocol: string;
      ip_protocol_source: string;
      dns_resolved_ipv4_json: string;
      dns_resolved_ipv6_json: string;
      dns_checked_at: number | null;
      dns_ttl_expires_at: number | null;
      dns_conflict_warning: string | null;
      aux_diagnostic_ports_json: string;
    }>();
    const byId = new Map(nodeRows.results.map((r) => [r.id, r]));
    expect(byId.get('n_v6')).toMatchObject({
      ip_version_override: 'auto',
      detected_ip_protocol: 'ipv6',
      ip_protocol_source: 'literal',
      dns_resolved_ipv4_json: '[]',
      dns_resolved_ipv6_json: '[]',
      dns_checked_at: null,
      dns_ttl_expires_at: null,
      dns_conflict_warning: null,
      aux_diagnostic_ports_json: '[]',
    });
    expect(byId.get('n_v4')).toMatchObject({
      ip_version_override: 'auto',
      detected_ip_protocol: 'ipv4',
      ip_protocol_source: 'literal',
    });
    expect(byId.get('n_dom')).toMatchObject({
      ip_version_override: 'auto',
      detected_ip_protocol: 'unknown',
      ip_protocol_source: 'unknown',
    });

    const taskRow = await env.DB.prepare(
      'SELECT target_ip_version, resolved_target_ip FROM check_tasks WHERE id = ?',
    )
      .bind('task_legacy')
      .first<{ target_ip_version: number; resolved_target_ip: string | null }>();
    expect(taskRow).toEqual({ target_ip_version: 4, resolved_target_ip: null });

    const obsIdx = await env.DB.prepare(
      "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='probe_observations' AND name NOT LIKE 'sqlite_%'",
    ).all<{ name: string }>();
    expect(obsIdx.results.length).toBeLessThanOrEqual(2);

    const taskIdx = await env.DB.prepare(
      "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='check_tasks' AND name NOT LIKE 'sqlite_%'",
    ).all<{ name: string }>();
    expect(taskIdx.results.length).toBeLessThanOrEqual(2);
  });
});
