import { env } from 'cloudflare:workers';
import { and, eq } from 'drizzle-orm';
import { beforeEach, describe, expect, it } from 'vitest';
import { createApiApp } from '../src/api/app';
import { createDb } from '../src/db/client';
import { adminSessions, nodes, subscriptionNodes, subscriptions } from '../src/db/schema';
import type { QueuePayload } from '../src/queue/consumer';
import { runDueSubscriptionAutoSync } from '../src/scheduler/cron-workflows';
import { encryptSecret, sha256Hex } from '../src/security/crypto';
import { syncSubscription } from '../src/subscriptions/sync';
import { applyInitialMigration } from './helpers/migrate';

async function insertSubscription(
  db: ReturnType<typeof createDb>,
  id: string,
  name: string,
  url: string,
  nowMs: number,
): Promise<void> {
  const urlEncrypted = await encryptSecret(env.APP_MASTER_KEY, url, `subscriptions:${id}:url`);
  await db.insert(subscriptions).values({
    id,
    name,
    urlEncrypted,
    enabled: 1,
    syncIntervalMin: 360,
    createdAt: nowMs,
    updatedAt: nowMs,
  });
}

describe('subscription sync (D1 + SSRF + 512KB cap + multi-sub ownership)', () => {
  beforeEach(async () => {
    await applyInitialMigration(env.DB);
    await env.DB.prepare('DELETE FROM subscription_nodes').run();
    await env.DB.prepare('DELETE FROM nodes').run();
    await env.DB.prepare('DELETE FROM subscriptions').run();
  });

  it('decrypts subscription URL with record AAD, syncs allowlisted nodes, and never stores raw credentials', async () => {
    await applyInitialMigration(env.DB);
    const db = createDb(env.DB);
    const t1 = 1765100000000;

    await insertSubscription(
      db,
      'sub_basic',
      'Primary Sub',
      'https://sub.example.com/list?token=SECRET_SUB_TOK',
      t1,
    );

    const body = [
      'vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:443?sni=www.microsoft.com#HK-V6',
      'hysteria2://super-hy2-secret@hy.example.com:443?sni=bing.com#US-HY2',
    ].join('\n');

    const mockFetch: typeof fetch = async (input) => {
      const requestedUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      expect(requestedUrl).toBe('https://sub.example.com/list?token=SECRET_SUB_TOK');
      return new Response(body, { status: 200 });
    };

    const result = await syncSubscription(db, env, 'sub_basic', {
      fetchImpl: mockFetch,
      nowMs: t1 + 1000,
    });

    expect(result.status).toBe('ok');
    expect(result.shortCircuited).toBe(false);
    expect(result.nodeCount).toBe(2);
    expect(result.addedCount).toBe(2);
    expect(result.strippedSecretCount).toBeGreaterThanOrEqual(2);

    const subRow = await db
      .select()
      .from(subscriptions)
      .where(eq(subscriptions.id, 'sub_basic'))
      .get();
    expect(subRow).toMatchObject({
      lastSyncStatus: 'ok',
      lastSyncError: null,
      lastSyncAt: t1 + 1000,
      nodeCount: 2,
    });
    expect(subRow?.lastContentHash).toMatch(/^[0-9a-f]{64}$/);

    const allNodes = await db.select().from(nodes).all();
    expect(allNodes).toHaveLength(2);
    expect(JSON.stringify(allNodes)).not.toContain('11111111-2222');
    expect(JSON.stringify(allNodes)).not.toContain('super-hy2-secret');

    const hkNode = allNodes.find((n) => n.name === 'HK-V6');
    expect(hkNode).toMatchObject({
      host: '2001:db8::1',
      port: 443,
      sni: 'www.microsoft.com',
      endpointKey: '2001:db8::1:443',
      identityKey: '2001:db8::1:443|www.microsoft.com|tcp',
      transportFamily: 'tcp',
      probeCapability: 'tcp_supported',
      sourceType: 'subscription',
      sourceStatus: 'active',
    });

    const links = await db
      .select()
      .from(subscriptionNodes)
      .where(eq(subscriptionNodes.subscriptionId, 'sub_basic'))
      .all();
    expect(links).toHaveLength(2);
    expect(links.every((l) => l.removedAt === null && l.lastSeenAt === t1 + 1000)).toBe(true);
  });

  it('marks responses > 512 KB as skipped_too_large without mutating existing nodes', async () => {
    await applyInitialMigration(env.DB);
    const db = createDb(env.DB);
    const t1 = 1765200000000;

    await insertSubscription(db, 'sub_large', 'Large Sub', 'https://sub.example.com/big', t1);

    const initialBody = 'trojan://pass1@stay.example.com:443?sni=stay.example.com#Stay-1\n';
    await syncSubscription(db, env, 'sub_large', {
      fetchImpl: async () => new Response(initialBody, { status: 200 }),
      nowMs: t1,
    });

    const subBefore = await db
      .select()
      .from(subscriptions)
      .where(eq(subscriptions.id, 'sub_large'))
      .get();

    // Stream > 512 KB without Content-Length header
    const oversizedChunk = new TextEncoder().encode('a'.repeat(520 * 1024));
    const oversizedFetch: typeof fetch = async () =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(oversizedChunk);
            controller.close();
          },
        }),
        { status: 200 },
      );

    const res = await syncSubscription(db, env, 'sub_large', {
      fetchImpl: oversizedFetch,
      nowMs: t1 + 5000,
    });

    expect(res.status).toBe('skipped_too_large');
    expect(res.error).toBeTruthy();

    const subAfter = await db
      .select()
      .from(subscriptions)
      .where(eq(subscriptions.id, 'sub_large'))
      .get();
    expect(subAfter?.lastSyncStatus).toBe('skipped_too_large');
    expect(subAfter?.lastSyncAt).toBe(t1 + 5000);
    expect(subAfter?.lastContentHash).toBe(subBefore?.lastContentHash);
    expect(subAfter?.nodeCount).toBe(1);

    const remainingNodes = await db.select().from(nodes).all();
    expect(remainingNodes).toHaveLength(1);
    expect(remainingNodes[0]?.sourceStatus).toBe('active');
    expect(remainingNodes[0]?.updatedAt).toBe(t1);
  });

  it('short-circuits with zero node table writes when SHA-256 content hash matches', async () => {
    await applyInitialMigration(env.DB);
    const db = createDb(env.DB);
    const t1 = 1765300000000;
    const t2 = t1 + 60_000;

    await insertSubscription(db, 'sub_hash', 'Hash Sub', 'https://sub.example.com/same', t1);
    const body = 'trojan://pw1@hash.example.com:443?sni=hash.example.com#Hash-Node\n';
    const fetchImpl: typeof fetch = async () => new Response(body, { status: 200 });

    const first = await syncSubscription(db, env, 'sub_hash', { fetchImpl, nowMs: t1 });
    expect(first.shortCircuited).toBe(false);

    const second = await syncSubscription(db, env, 'sub_hash', { fetchImpl, nowMs: t2 });
    expect(second.status).toBe('ok');
    expect(second.shortCircuited).toBe(true);
    expect(second.addedCount).toBe(0);
    expect(second.updatedCount).toBe(0);

    const subRow = await db
      .select()
      .from(subscriptions)
      .where(eq(subscriptions.id, 'sub_hash'))
      .get();
    expect(subRow?.lastSyncAt).toBe(t2);
    expect(subRow?.lastSyncStatus).toBe('ok');

    // Verify zero writes occurred to nodes or subscription_nodes
    const nodeRow = await db.select().from(nodes).get();
    expect(nodeRow?.updatedAt).toBe(t1);
    const linkRow = await db.select().from(subscriptionNodes).get();
    expect(linkRow?.lastSeenAt).toBe(t1);
  });

  it('records redacted error without leaking subscription URL secrets on SSRF redirect block or fetch failure', async () => {
    await applyInitialMigration(env.DB);
    const db = createDb(env.DB);
    const t1 = 1765400000000;

    const secretUrl =
      'https://sub.example.com/private/SECRET_PATH_99?token=SECRET_TOK_88&custom=CUSTOM_SECRET_77';
    await insertSubscription(db, 'sub_ssrf', 'SSRF Sub', secretUrl, t1);

    const ssrfRedirectFetch: typeof fetch = async () =>
      new Response(null, {
        status: 302,
        headers: { Location: 'http://169.254.169.254/latest/meta-data/' },
      });

    const ssrfRes = await syncSubscription(db, env, 'sub_ssrf', {
      fetchImpl: ssrfRedirectFetch,
      nowMs: t1 + 1000,
    });

    expect(ssrfRes.status).toBe('error');
    expect(ssrfRes.error).toMatch(/SSRF|blocked/i);

    const subAfterSsrf = await db
      .select()
      .from(subscriptions)
      .where(eq(subscriptions.id, 'sub_ssrf'))
      .get();
    expect(subAfterSsrf?.lastSyncStatus).toBe('error');
    expect(subAfterSsrf?.lastSyncError).toBeTruthy();
    for (const secret of ['SECRET_PATH_99', 'SECRET_TOK_88', 'CUSTOM_SECRET_77']) {
      expect(subAfterSsrf?.lastSyncError ?? '').not.toContain(secret);
      expect(ssrfRes.error ?? '').not.toContain(secret);
    }

    // Also test a fetch error whose Error.message includes the raw subscription URL
    const leakyFetch: typeof fetch = async () => {
      throw new Error(`Upstream connection reset while requesting ${secretUrl}`);
    };
    const errRes = await syncSubscription(db, env, 'sub_ssrf', {
      fetchImpl: leakyFetch,
      nowMs: t1 + 2000,
    });
    expect(errRes.status).toBe('error');
    const subAfterErr = await db
      .select()
      .from(subscriptions)
      .where(eq(subscriptions.id, 'sub_ssrf'))
      .get();
    for (const secret of ['SECRET_PATH_99', 'SECRET_TOK_88', 'CUSTOM_SECRET_77']) {
      expect(subAfterErr?.lastSyncError ?? '').not.toContain(secret);
      expect(errRes.error ?? '').not.toContain(secret);
    }
  });

  it('handles multi-subscription shared identity_key soft-removal and restoration accurately', async () => {
    await applyInitialMigration(env.DB);
    const db = createDb(env.DB);
    const t1 = 1765500000000;
    const t2 = t1 + 10_000;
    const t3 = t1 + 20_000;
    const t4 = t1 + 30_000;

    await insertSubscription(db, 'sub_a', 'Sub A', 'https://a.example.com/sub', t1);
    await insertSubscription(db, 'sub_b', 'Sub B', 'https://b.example.com/sub', t1);

    const sharedLine = 'vless://uuid-shared@shared.example.com:443?sni=shared.example.com#Shared-A';
    const sharedLineB = 'trojan://pass-shared@shared.example.com:443?sni=shared.example.com#Shared-B';
    const onlyALine = 'trojan://pass-a@only-a.example.com:443?sni=only-a.example.com#Only-A';
    const onlyBLine = 'trojan://pass-b@only-b.example.com:443?sni=only-b.example.com#Only-B';

    // 1. Both Sub A and Sub B sync containing the shared endpoint
    await syncSubscription(db, env, 'sub_a', {
      fetchImpl: async () => new Response(`${sharedLine}\n${onlyALine}\n`, { status: 200 }),
      nowMs: t1,
    });
    await syncSubscription(db, env, 'sub_b', {
      fetchImpl: async () => new Response(`${sharedLineB}\n${onlyBLine}\n`, { status: 200 }),
      nowMs: t1,
    });

    const sharedIdentity = 'shared.example.com:443|shared.example.com|tcp';
    const sharedNodeInitial = await db
      .select()
      .from(nodes)
      .where(eq(nodes.identityKey, sharedIdentity))
      .get();
    expect(sharedNodeInitial).toBeDefined();
    expect(sharedNodeInitial?.sourceStatus).toBe('active');

    const sharedLinksInitial = await db
      .select()
      .from(subscriptionNodes)
      .where(eq(subscriptionNodes.nodeId, sharedNodeInitial!.id))
      .all();
    expect(sharedLinksInitial).toHaveLength(2);

    // 2. Sub A removes BOTH shared and only-a
    const resA2 = await syncSubscription(db, env, 'sub_a', {
      fetchImpl: async () =>
        new Response('trojan://pw-new@new-a.example.com:443?sni=new-a.example.com#New-A\n', {
          status: 200,
        }),
      nowMs: t2,
    });
    expect(resA2.removedLinkCount).toBe(2);
    expect(resA2.markedRemovedFromSourceCount).toBe(1); // Only only-a, NOT shared!

    const onlyANode = await db
      .select()
      .from(nodes)
      .where(eq(nodes.identityKey, 'only-a.example.com:443|only-a.example.com|tcp'))
      .get();
    expect(onlyANode?.sourceStatus).toBe('removed_from_source');

    const sharedAfterARemove = await db
      .select()
      .from(nodes)
      .where(eq(nodes.identityKey, sharedIdentity))
      .get();
    expect(sharedAfterARemove?.sourceStatus).toBe('active'); // Still referenced by Sub B!

    const linkAAfterRemove = await db
      .select()
      .from(subscriptionNodes)
      .where(
        and(
          eq(subscriptionNodes.subscriptionId, 'sub_a'),
          eq(subscriptionNodes.nodeId, sharedNodeInitial!.id),
        ),
      )
      .get();
    expect(linkAAfterRemove?.removedAt).toBe(t2);

    // 3. Sub B removes shared as well -> now 0 active links remain -> removed_from_source
    const resB2 = await syncSubscription(db, env, 'sub_b', {
      fetchImpl: async () => new Response(`${onlyBLine}\n`, { status: 200 }),
      nowMs: t3,
    });
    expect(resB2.removedLinkCount).toBe(1);
    expect(resB2.markedRemovedFromSourceCount).toBe(1);

    const sharedAfterBothRemove = await db
      .select()
      .from(nodes)
      .where(eq(nodes.identityKey, sharedIdentity))
      .get();
    expect(sharedAfterBothRemove?.sourceStatus).toBe('removed_from_source');

    // 4. Shared reappears in Sub A -> restored to active & removedAt cleared
    const resA3 = await syncSubscription(db, env, 'sub_a', {
      fetchImpl: async () => new Response(`${sharedLine}\n`, { status: 200 }),
      nowMs: t4,
    });
    expect(resA3.restoredCount).toBe(1);

    const sharedRestored = await db
      .select()
      .from(nodes)
      .where(eq(nodes.identityKey, sharedIdentity))
      .get();
    expect(sharedRestored?.sourceStatus).toBe('active');

    const linkARestored = await db
      .select()
      .from(subscriptionNodes)
      .where(
        and(
          eq(subscriptionNodes.subscriptionId, 'sub_a'),
          eq(subscriptionNodes.nodeId, sharedNodeInitial!.id),
        ),
      )
      .get();
    expect(linkARestored?.removedAt).toBeNull();
    expect(linkARestored?.lastSeenAt).toBe(t4);
  });

  it('never flips manual nodes to removed_from_source and preserves manual_override_json fields', async () => {
    await applyInitialMigration(env.DB);
    const db = createDb(env.DB);
    const t1 = 1765600000000;
    const t2 = t1 + 10_000;
    const t3 = t1 + 20_000;

    await insertSubscription(db, 'sub_ov', 'Override Sub', 'https://ov.example.com/sub', t1);

    // Pre-insert a manual node
    await db.insert(nodes).values({
      id: 'node_manual_1',
      name: 'Handcrafted Manual Node',
      host: 'manual.example.com',
      port: 443,
      sni: 'manual.example.com',
      endpointKey: 'manual.example.com:443',
      identityKey: 'manual.example.com:443|manual.example.com|tcp',
      transportFamily: 'tcp',
      protocolHint: 'manual',
      probeCapability: 'tcp_supported',
      tagsJson: '["core"]',
      groupName: 'ManualGroup',
      sourceType: 'manual',
      sourceStatus: 'active',
      manualOverrideJson: JSON.stringify({ name: true, tags: true, groupName: true }),
      enabled: 0,
      createdAt: t1,
      updatedAt: t1,
    });

    // Pre-insert a subscription node with array-style manual_override_json
    await db.insert(nodes).values({
      id: 'node_sub_override',
      name: 'User Renamed Node',
      host: 'ov.example.com',
      port: 443,
      sni: 'ov.example.com',
      endpointKey: 'ov.example.com:443',
      identityKey: 'ov.example.com:443|ov.example.com|tcp',
      transportFamily: 'tcp',
      protocolHint: 'vless',
      probeCapability: 'tcp_supported',
      tagsJson: '["vip"]',
      groupName: 'Pinned',
      sourceType: 'subscription',
      sourceStatus: 'active',
      manualOverrideJson: JSON.stringify(['name', 'tags', 'groupName']),
      enabled: 1,
      createdAt: t1,
      updatedAt: t1,
    });

    // First sync includes both nodes plus a regular node
    await syncSubscription(db, env, 'sub_ov', {
      fetchImpl: async () =>
        new Response(
          [
            'vless://u1@manual.example.com:443?sni=manual.example.com#Sub-Tried-Rename-Manual',
            'vless://u2@ov.example.com:443?sni=ov.example.com#Sub-Tried-Rename-Ov',
            'trojan://p3@normal.example.com:443?sni=normal.example.com#Normal-V1',
          ].join('\n'),
          { status: 200 },
        ),
      nowMs: t2,
    });

    const manualAfterSync = await db
      .select()
      .from(nodes)
      .where(eq(nodes.id, 'node_manual_1'))
      .get();
    expect(manualAfterSync).toMatchObject({
      name: 'Handcrafted Manual Node',
      tagsJson: '["core"]',
      groupName: 'ManualGroup',
      sourceType: 'manual',
      sourceStatus: 'active',
      enabled: 0,
    });

    const ovAfterSync = await db
      .select()
      .from(nodes)
      .where(eq(nodes.id, 'node_sub_override'))
      .get();
    expect(ovAfterSync).toMatchObject({
      name: 'User Renamed Node',
      tagsJson: '["vip"]',
      groupName: 'Pinned',
    });

    // Second sync removes manual node from subscription and renames normal node
    await syncSubscription(db, env, 'sub_ov', {
      fetchImpl: async () =>
        new Response(
          [
            'vless://u2@ov.example.com:443?sni=ov.example.com#Sub-Tried-Rename-Ov-2',
            'trojan://p3@normal.example.com:443?sni=normal.example.com#Normal-V2',
          ].join('\n'),
          { status: 200 },
        ),
      nowMs: t3,
    });

    const manualAfterRemove = await db
      .select()
      .from(nodes)
      .where(eq(nodes.id, 'node_manual_1'))
      .get();
    expect(manualAfterRemove?.sourceType).toBe('manual');
    expect(manualAfterRemove?.sourceStatus).toBe('active'); // Never removed_from_source!

    const normalAfterRename = await db
      .select()
      .from(nodes)
      .where(eq(nodes.identityKey, 'normal.example.com:443|normal.example.com|tcp'))
      .get();
    expect(normalAfterRename?.name).toBe('Normal-V2');
  });

  it('returns skipped_too_large when Worker streaming encounters unsupported complex YAML anchors with 0 extracted nodes', async () => {
    await applyInitialMigration(env.DB);
    const db = createDb(env.DB);
    const t1 = 1765700000000;

    await insertSubscription(db, 'sub_yaml', 'Anchor Sub', 'https://yaml.example.com/clash.yaml', t1);
    await syncSubscription(db, env, 'sub_yaml', {
      fetchImpl: async () =>
        new Response('trojan://p@keep.example.com:443?sni=keep.example.com#Keep\n', { status: 200 }),
      nowMs: t1,
    });

    const anchorOnlyClash = [
      'defaults: &def',
      '  type: trojan',
      '  port: 443',
      'proxies:',
      '  - <<: *def',
      '    name: Anchored-Only',
      '    server: anchored.example.com',
      '    password: secret',
    ].join('\n');

    const res = await syncSubscription(db, env, 'sub_yaml', {
      fetchImpl: async () => new Response(anchorOnlyClash, { status: 200 }),
      nowMs: t1 + 1000,
    });

    expect(res.status).toBe('skipped_too_large');
    const kept = await db.select().from(nodes).all();
    expect(kept).toHaveLength(1);
    expect(kept[0]?.sourceStatus).toBe('active');
  });

  it('handles Content-Length > 512KB, non-2xx HTTP status, and > 50-node D1 chunking cleanly', async () => {
    const db = createDb(env.DB);
    const t1 = 1765800000000;

    await insertSubscription(db, 'sub_chunk', 'Chunk Sub', 'https://chunk.example.com/list', t1);

    // 1. 65 nodes (crosses D1_IN_CHUNK_SIZE=50 boundary for lookup, soft-removal, and orphan check)
    const lines65 = Array.from(
      { length: 65 },
      (_, i) => `vless://u-${i}@node-${i}.chunk.example.com:443?sni=sni-${i}.example.com#N-${i}`,
    ).join('\n');

    const res1 = await syncSubscription(db, env, 'sub_chunk', {
      fetchImpl: async () => new Response(lines65, { status: 200 }),
      nowMs: t1,
    });
    expect(res1.status).toBe('ok');
    expect(res1.nodeCount).toBe(65);
    expect(res1.addedCount).toBe(65);

    // 2. Content-Length > 512KB rejected without mutating 65 existing nodes
    const resCl = await syncSubscription(db, env, 'sub_chunk', {
      fetchImpl: async () =>
        new Response('small', {
          status: 200,
          headers: { 'Content-Length': String(600 * 1024) },
        }),
      nowMs: t1 + 1000,
    });
    expect(resCl.status).toBe('skipped_too_large');

    // 3. HTTP 500 recorded as error without mutating 65 existing nodes
    const res500 = await syncSubscription(db, env, 'sub_chunk', {
      fetchImpl: async () => new Response('Internal error', { status: 500 }),
      nowMs: t1 + 2000,
    });
    expect(res500.status).toBe('error');
    expect(res500.error).toContain('500');

    // 4. Shrink from 65 nodes down to 5 nodes -> soft-removes 60 nodes across chunk boundary
    const lines5 = Array.from(
      { length: 5 },
      (_, i) => `vless://u-${i}@node-${i}.chunk.example.com:443?sni=sni-${i}.example.com#N-${i}`,
    ).join('\n');
    const resShrink = await syncSubscription(db, env, 'sub_chunk', {
      fetchImpl: async () => new Response(lines5, { status: 200 }),
      nowMs: t1 + 3000,
    });
    expect(resShrink.status).toBe('ok');
    expect(resShrink.nodeCount).toBe(5);
    expect(resShrink.removedLinkCount).toBe(60);
    expect(resShrink.markedRemovedFromSourceCount).toBe(60);

    // 5. Missing subscription ID throws
    await expect(syncSubscription(db, env, 'sub_missing')).rejects.toThrow(/not found/i);
  });

  it('returns skipped_too_large and preserves existing nodes on partial-anchor Clash or complex proxies: headers', async () => {
    const db = createDb(env.DB);
    const t1 = 1765900000000;

    await insertSubscription(db, 'sub_partial', 'Partial Anchor Sub', 'https://partial.example.com/clash.yaml', t1);
    await syncSubscription(db, env, 'sub_partial', {
      fetchImpl: async () =>
        new Response(
          [
            'trojan://p1@keep1.example.com:443?sni=keep1.example.com#Keep-1',
            'trojan://p2@keep2.example.com:443?sni=keep2.example.com#Keep-2',
          ].join('\n'),
          { status: 200 },
        ),
      nowMs: t1,
    });

    // Partial anchor Clash: 1 plain proxy + 1 anchored proxy (nodes.length > 0, unsupportedComplexYaml === true)
    const partialAnchorClash = [
      'defaults: &def',
      '  type: trojan',
      '  port: 443',
      'proxies:',
      '  - { name: "Plain-Only", type: trojan, server: plain.example.com, port: 443, password: "pw1" }',
      '  - <<: *def',
      '    name: Anchored-Node',
      '    server: keep2.example.com',
      '    password: pw2',
    ].join('\n');

    const partialRes = await syncSubscription(db, env, 'sub_partial', {
      fetchImpl: async () => new Response(partialAnchorClash, { status: 200 }),
      nowMs: t1 + 1000,
    });
    expect(partialRes.status).toBe('skipped_too_large');
    expect(partialRes.warnings.length).toBeGreaterThanOrEqual(1);

    // Complex top-level proxies: header (inline flow array) must also skip without wiping nodes
    const inlineArrayClash =
      'proxies: [{ name: "Inline", type: trojan, server: inline.example.com, port: 443, password: "pw3" }]\n';
    const inlineRes = await syncSubscription(db, env, 'sub_partial', {
      fetchImpl: async () => new Response(inlineArrayClash, { status: 200 }),
      nowMs: t1 + 2000,
    });
    expect(inlineRes.status).toBe('skipped_too_large');

    // Both original nodes must remain active and untouched
    const remaining = await db.select().from(nodes).all();
    expect(remaining).toHaveLength(2);
    expect(remaining.every((n) => n.sourceStatus === 'active' && n.updatedAt === t1)).toBe(true);
  });

  it('skips no-op UPDATEs for unchanged existing nodes and batches only dirty updates and new inserts', async () => {
    const db = createDb(env.DB);
    const t1 = 1766000000000;
    const t2 = t1 + 60_000;

    await insertSubscription(db, 'sub_noop', 'Noop Sub', 'https://noop.example.com/sub', t1);
    const initialBody = [
      'trojan://p1@stay-same.example.com:443?sni=stay-same.example.com#Stay-Same',
      'trojan://p2@will-rename.example.com:443?sni=will-rename.example.com#Old-Name',
      'vless://u3@override-same.example.com:443?sni=override-same.example.com#Initial-Ov',
    ].join('\n');

    const res1 = await syncSubscription(db, env, 'sub_noop', {
      fetchImpl: async () => new Response(initialBody, { status: 200 }),
      nowMs: t1,
    });
    expect(res1.addedCount).toBe(3);
    expect(res1.updatedCount).toBe(0);

    // Mark third node's name as manually overridden so subscription rename is a no-op on nodes table
    await db
      .update(nodes)
      .set({
        name: 'Pinned-Name',
        manualOverrideJson: JSON.stringify({ name: true }),
      })
      .where(eq(nodes.identityKey, 'override-same.example.com:443|override-same.example.com|tcp'));

    // Second sync: node 1 unchanged, node 2 renamed (dirty), node 3 name overridden (no-op), node 4 added
    const updatedBody = [
      'trojan://p1@stay-same.example.com:443?sni=stay-same.example.com#Stay-Same',
      'trojan://p2@will-rename.example.com:443?sni=will-rename.example.com#New-Name',
      'vless://u3@override-same.example.com:443?sni=override-same.example.com#Sub-New-Name-Ignored',
      'trojan://p4@brand-new.example.com:443?sni=brand-new.example.com#Brand-New',
    ].join('\n');

    const res2 = await syncSubscription(db, env, 'sub_noop', {
      fetchImpl: async () => new Response(updatedBody, { status: 200 }),
      nowMs: t2,
    });
    expect(res2.status).toBe('ok');
    expect(res2.addedCount).toBe(1);
    expect(res2.updatedCount).toBe(1); // Only will-rename was dirty!

    const stayNode = await db
      .select()
      .from(nodes)
      .where(eq(nodes.identityKey, 'stay-same.example.com:443|stay-same.example.com|tcp'))
      .get();
    expect(stayNode?.updatedAt).toBe(t1); // Zero no-op UPDATE!

    const overrideNode = await db
      .select()
      .from(nodes)
      .where(eq(nodes.identityKey, 'override-same.example.com:443|override-same.example.com|tcp'))
      .get();
    expect(overrideNode?.name).toBe('Pinned-Name');
    expect(overrideNode?.updatedAt).toBe(t1); // Overridden field caused zero no-op UPDATE!

    const renamedNode = await db
      .select()
      .from(nodes)
      .where(eq(nodes.identityKey, 'will-rename.example.com:443|will-rename.example.com|tcp'))
      .get();
    expect(renamedNode?.name).toBe('New-Name');
    expect(renamedNode?.updatedAt).toBe(t2);
  });

  it('Final Fix Wave (#2): emits addedDomainTargets & enqueues queue_dns_refresh (cron + API), initializes literal IPv4/IPv6 without DoH enqueue, and preserves ipVersionOverride & auxDiagnosticPorts across sync', async () => {
    const db = createDb(env.DB);
    const t1 = 1766100000000;
    const t2 = t1 + 60_000;

    // 1. Direct syncSubscription: mixed literal IPv4, literal IPv6, and domain nodes
    await insertSubscription(db, 'sub_dns_direct', 'DNS Direct Sub', 'https://dns-direct.example.com/sub', t1);
    const body1 = [
      'trojan://pw1@1.1.1.1:443?sni=cf.example.com#Literal-V4',
      'vless://u2@[2606:4700::1]:443?sni=cf6.example.com#Literal-V6',
      'trojan://pw3@dom-alpha.example.com:443?sni=dom-alpha.example.com#Domain-Alpha',
      'trojan://pw4@dom-beta.example.com:8443?sni=dom-beta.example.com#Domain-Beta',
    ].join('\n');

    const directRes = await syncSubscription(db, env, 'sub_dns_direct', {
      fetchImpl: async () => new Response(body1, { status: 200 }),
      nowMs: t1,
    });
    expect(directRes.status).toBe('ok');
    expect(directRes.addedCount).toBe(4);
    // Only the 2 domain nodes should be emitted in addedDomainTargets (literal IPv4/IPv6 excluded)
    expect(directRes.addedDomainTargets).toHaveLength(2);
    expect(directRes.addedDomainTargets.map((t) => t.host).sort()).toEqual([
      'dom-alpha.example.com',
      'dom-beta.example.com',
    ]);

    // Literal IPv4/IPv6 initialized immediately without DoH
    const litV4 = await db
      .select()
      .from(nodes)
      .where(eq(nodes.host, '1.1.1.1'))
      .get();
    expect(litV4?.detectedIpProtocol).toBe('ipv4');
    expect(litV4?.ipProtocolSource).toBe('literal');
    expect(JSON.parse(litV4?.dnsResolvedIpv4Json ?? '[]')).toEqual(['1.1.1.1']);

    const litV6 = await db
      .select()
      .from(nodes)
      .where(eq(nodes.host, '2606:4700::1'))
      .get();
    expect(litV6?.detectedIpProtocol).toBe('ipv6');
    expect(litV6?.ipProtocolSource).toBe('literal');
    expect(JSON.parse(litV6?.dnsResolvedIpv6Json ?? '[]')).toEqual(['2606:4700::1']);

    // Domain nodes remain unknown until DoH queue runs
    const domAlpha = await db
      .select()
      .from(nodes)
      .where(eq(nodes.host, 'dom-alpha.example.com'))
      .get();
    expect(domAlpha?.detectedIpProtocol).toBe('unknown');
    expect(domAlpha?.ipProtocolSource).toBe('unknown');

    // Protect ipVersionOverride & auxDiagnosticPorts via manual_override_json and re-sync with renamed node
    await db
      .update(nodes)
      .set({
        ipVersionOverride: 'ipv6',
        detectedIpProtocol: 'ipv6',
        ipProtocolSource: 'manual_override',
        auxDiagnosticPortsJson: JSON.stringify([80, 22]),
        manualOverrideJson: JSON.stringify({
          ipVersionOverride: true,
          auxDiagnosticPorts: true,
        }),
      })
      .where(eq(nodes.id, domAlpha!.id));

    const body2 = [
      'trojan://pw1@1.1.1.1:443?sni=cf.example.com#Literal-V4',
      'vless://u2@[2606:4700::1]:443?sni=cf6.example.com#Literal-V6',
      'trojan://pw3@dom-alpha.example.com:443?sni=dom-alpha.example.com#Domain-Alpha-Renamed',
      'trojan://pw4@dom-beta.example.com:8443?sni=dom-beta.example.com#Domain-Beta',
    ].join('\n');

    const resAfterOverride = await syncSubscription(db, env, 'sub_dns_direct', {
      fetchImpl: async () => new Response(body2, { status: 200 }),
      nowMs: t2,
    });
    expect(resAfterOverride.status).toBe('ok');
    expect(resAfterOverride.addedDomainTargets).toEqual([]);

    const domAlphaAfter = await db
      .select()
      .from(nodes)
      .where(eq(nodes.id, domAlpha!.id))
      .get();
    expect(domAlphaAfter?.name).toBe('Domain-Alpha-Renamed');
    expect(domAlphaAfter?.ipVersionOverride).toBe('ipv6');
    expect(domAlphaAfter?.detectedIpProtocol).toBe('ipv6');
    expect(domAlphaAfter?.ipProtocolSource).toBe('manual_override');
    expect(JSON.parse(domAlphaAfter?.auxDiagnosticPortsJson ?? '[]')).toEqual([80, 22]);

    // 2. Cron runDueSubscriptionAutoSync enqueues queue_dns_refresh for newly added domain nodes only
    await insertSubscription(db, 'sub_dns_cron', 'DNS Cron Sub', 'https://dns-cron.example.com/sub', t1);
    const cronSent: QueuePayload[] = [];
    const spyQueue = {
      async send(body: unknown) {
        cronSent.push(body as QueuePayload);
      },
      async sendBatch(messages: Iterable<MessageSendRequest<unknown>>) {
        for (const m of messages) {
          cronSent.push(m.body as QueuePayload);
        }
      },
    } as unknown as Queue;
    const testEnv: Cloudflare.Env = { ...env, CHECK_QUEUE: spyQueue };

    const cronBody = [
      'trojan://pw@8.8.8.8:443?sni=dns.google#Cron-Lit-V4',
      'trojan://pw@cron-new-dom.example.com:443?sni=cron-new-dom.example.com#Cron-Domain',
    ].join('\n');
    const cronRes = await runDueSubscriptionAutoSync(db, testEnv, t2 + 1000, {
      fetchImpl: async () => new Response(cronBody, { status: 200 }),
    });
    expect(cronRes.synced).toBe(1);
    expect(cronRes.errors).toEqual([]);
    const cronDnsMsgs = cronSent.filter((m) => m.type === 'queue_dns_refresh');
    expect(cronDnsMsgs).toHaveLength(1);
    expect(cronDnsMsgs[0]?.hosts).toEqual(['cron-new-dom.example.com']);

    // 3. API POST /api/v1/subscriptions/:id/sync enqueues queue_dns_refresh for newly added domain nodes only
    await insertSubscription(db, 'sub_dns_api', 'DNS API Sub', 'https://dns-api.example.com/sub', t1);
    const apiSent: QueuePayload[] = [];
    const apiSpyQueue = {
      async send(body: unknown) {
        apiSent.push(body as QueuePayload);
      },
      async sendBatch(messages: Iterable<MessageSendRequest<unknown>>) {
        for (const m of messages) {
          apiSent.push(m.body as QueuePayload);
        }
      },
    } as unknown as Queue;
    const apiEnv: Cloudflare.Env = { ...env, CHECK_QUEUE: apiSpyQueue };

    const rawToken = 'tok_sub_dns_sync_f2';
    const tokenHash = await sha256Hex(rawToken);
    const sessNow = Date.now();
    await db.insert(adminSessions).values({
      id: 'sess_sub_dns_f2',
      tokenHash,
      createdAt: sessNow,
      lastSeenAt: sessNow,
      expiresAt: sessNow + 3_600_000,
    });

    const origFetch = globalThis.fetch;
    globalThis.fetch = (async () =>
      new Response(
        [
          'vless://u@[2606:4700:4700::1111]:443?sni=cf6.example.com#API-Lit-V6',
          'trojan://pw@api-new-dom.example.com:443?sni=api-new-dom.example.com#API-Domain',
        ].join('\n'),
        { status: 200 },
      )) as typeof fetch;

    try {
      const app = createApiApp();
      const res = await app.fetch(
        new Request('https://app.example/api/v1/subscriptions/sub_dns_api/sync', {
          method: 'POST',
          headers: {
            Cookie: `nc_session=${rawToken}`,
            Origin: 'https://app.example',
            'X-NC-CSRF': '1',
          },
        }),
        apiEnv,
      );
      expect(res.status).toBe(200);
      const apiDnsMsgs = apiSent.filter((m) => m.type === 'queue_dns_refresh');
      expect(apiDnsMsgs).toHaveLength(1);
      expect(apiDnsMsgs[0]?.hosts).toEqual(['api-new-dom.example.com']);
    } finally {
      globalThis.fetch = origFetch;
      await env.DB.prepare('DELETE FROM admin_sessions WHERE id = ?').bind('sess_sub_dns_f2').run();
    }
  });
});


