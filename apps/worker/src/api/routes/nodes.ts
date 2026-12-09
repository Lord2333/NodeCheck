import {
  CheckStrategySchema,
  CheckTypeSchema,
  NodeStatusSchema,
  PollingConfigSchema,
  ProbeCapabilitySchema,
  StagesConfigSchema,
  ThresholdsSchema,
  TransportFamilySchema,
  buildEndpointKey,
  buildIdentityKey,
  classifyTransport,
  createParsedEndpoint,
  dedupeParsedEndpoints,
  isValidHost,
  normalizeHost,
  normalizeProtocolHint,
  normalizeSni,
  parseSubscriptionWorker,
  sanitizeNodeName,
  type ParsedEndpoint,
} from '@nodecheck/shared';
import { and, asc, desc, eq, gte, inArray } from 'drizzle-orm';
import { Hono } from 'hono';
import { z } from 'zod';
import {
  checkPlans,
  nodeBatchSummaries,
  nodeCurrentStates,
  nodeDailyStats,
  nodePlanStates,
  nodes,
  probeObservations,
  subscriptionNodes,
  subscriptions,
} from '../../db/schema';
import { normalizeEvidenceSummary } from '../../engine/rollup';
import { triggerManualBatch } from '../../scheduler/tick';
import { parseManualOverrides } from '../../subscriptions/sync';
import {
  ApiError,
  type ApiAppEnv,
  chunkArray,
  ok,
  parseJsonBody,
  parseJsonSafe,
  parseQuery,
  recordAuditLog,
} from '../helpers';

const D1_IN_CHUNK_SIZE = 50;
const D1_NODE_INSERT_CHUNK_SIZE = 5; // 5 * 18 cols = 90 bound params (< 100 D1 limit)
const MAX_RAW_IMPORT_BYTES = 512 * 1024;

const NodesListQuerySchema = z.object({
  status: NodeStatusSchema.optional(),
  group: z.string().trim().min(1).optional(),
  tag: z.string().trim().min(1).optional(),
  search: z.string().trim().min(1).optional(),
  enabled: z.enum(['true', 'false', '1', '0']).optional(),
  probeCapability: ProbeCapabilitySchema.optional(),
  sourceStatus: z.enum(['active', 'removed_from_source']).optional(),
  limit: z.coerce.number().int().min(1).max(1000).default(200),
  offset: z.coerce.number().int().min(0).default(0),
});

const CreateNodeBodySchema = z.object({
  name: z.string().trim().max(200).optional(),
  host: z.string().trim().min(1).max(255),
  port: z.number().int().min(1).max(65535),
  sni: z.string().trim().max(255).nullable().optional(),
  protocolHint: z.string().trim().max(64).nullable().optional(),
  networkHint: z.string().trim().max(32).nullable().optional(),
  transportFamily: TransportFamilySchema.optional(),
  tags: z.array(z.string().trim().min(1).max(64)).max(50).optional(),
  groupName: z.string().trim().max(120).nullable().optional(),
  enabled: z.boolean().default(true),
});

// Strict allowlisted endpoint fields — unknown credential fields (password, uuid, token, etc.) are stripped by Zod.
const AllowlistedEndpointSchema = z
  .object({
    name: z.string().trim().max(200).nullable().optional(),
    host: z.string().trim().min(1).max(255),
    port: z.union([z.number().int().min(1).max(65535), z.string().regex(/^\d{1,5}$/)]),
    sni: z.string().trim().max(255).nullable().optional(),
    protocolHint: z.string().trim().max(64).nullable().optional(),
    networkHint: z.string().trim().max(32).nullable().optional(),
    transportFamily: TransportFamilySchema.optional(),
    tags: z.array(z.string().trim().min(1).max(64)).max(50).optional(),
    groupName: z.string().trim().max(120).nullable().optional(),
  })
  .strip();

const ImportNodesBodySchema = z
  .object({
    rawText: z.string().max(MAX_RAW_IMPORT_BYTES).optional(),
    endpoints: z.array(AllowlistedEndpointSchema).max(1000).optional(),
    groupName: z.string().trim().max(120).nullable().optional(),
    tags: z.array(z.string().trim().min(1).max(64)).max(50).optional(),
  })
  .refine(
    (v) =>
      (typeof v.rawText === 'string' && v.rawText.trim().length > 0) ||
      (Array.isArray(v.endpoints) && v.endpoints.length > 0),
    { message: 'Provide either rawText or a non-empty endpoints array' },
  );

const PatchNodeBodySchema = z.object({
  name: z.string().trim().min(1).max(200).optional(),
  host: z.string().trim().min(1).max(255).optional(),
  port: z.number().int().min(1).max(65535).optional(),
  sni: z.string().trim().max(255).nullable().optional(),
  protocolHint: z.string().trim().max(64).nullable().optional(),
  transportFamily: TransportFamilySchema.optional(),
  tags: z.array(z.string().trim().min(1).max(64)).max(50).optional(),
  groupName: z.string().trim().max(120).nullable().optional(),
  enabled: z.boolean().optional(),
  clearManualOverrides: z.boolean().optional(),
});

const CheckNowBodySchema = z.object({
  planId: z.string().min(1).nullable().optional(),
  stagesConfig: StagesConfigSchema.optional(),
  enabledCheckTypes: z.array(CheckTypeSchema).min(1).optional(),
  checkStrategy: CheckStrategySchema.optional(),
  pollingConfig: PollingConfigSchema.partial().optional(),
  thresholds: ThresholdsSchema.partial().optional(),
  mutateHysteresis: z.boolean().default(false),
  sendNotifications: z.boolean().default(false),
});

const BatchCheckNowBodySchema = CheckNowBodySchema.extend({
  nodeIds: z.array(z.string().trim().min(1)).min(1).max(200),
});

const HistoryQuerySchema = z.object({
  days: z.coerce.number().int().min(1).max(365).default(30),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  planId: z.string().min(1).optional(),
});

function formatNodeRow(
  row: typeof nodes.$inferSelect,
  currentState?: typeof nodeCurrentStates.$inferSelect | null,
) {
  const tags = parseJsonSafe<string[]>(row.tagsJson, []);
  const manualOverrides = [...parseManualOverrides(row.manualOverrideJson)].sort();
  return {
    id: row.id,
    name: row.name,
    host: row.host,
    port: row.port,
    sni: row.sni,
    endpointKey: row.endpointKey,
    identityKey: row.identityKey,
    transportFamily: row.transportFamily,
    protocolHint: row.protocolHint,
    probeCapability: row.probeCapability,
    tags: Array.isArray(tags) ? tags : [],
    groupName: row.groupName,
    sourceType: row.sourceType,
    sourceStatus: row.sourceStatus,
    manualOverrides,
    enabled: row.enabled === 1,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    currentState: currentState
      ? {
          status: currentState.status,
          sourcePlanId: currentState.sourcePlanId,
          lastBatchId: currentState.lastBatchId,
          lastCheckedAt: currentState.lastCheckedAt,
          lastValidCheckAt: currentState.lastValidCheckAt,
          lastStatusChangedAt: currentState.lastStatusChangedAt,
          ruleVersion: currentState.ruleVersion,
          explanationText: currentState.explanationText,
          evidenceSummary: normalizeEvidenceSummary(
            parseJsonSafe(currentState.evidenceSummaryJson, null),
          ),
        }
      : null,
  };
}

export function createNodesRoutes(): Hono<ApiAppEnv> {
  const app = new Hono<ApiAppEnv>();

  app.get('/', async (c) => {
    const db = c.get('db');
    const q = parseQuery(c, NodesListQuerySchema);

    const [allNodes, allStates] = await Promise.all([
      db.select().from(nodes).orderBy(desc(nodes.createdAt)).all(),
      db.select().from(nodeCurrentStates).all(),
    ]);

    const stateMap = new Map(allStates.map((s) => [s.nodeId, s]));
    const groupsSet = new Set<string>();
    const tagsSet = new Set<string>();

    const formatted = allNodes.map((row) => {
      const item = formatNodeRow(row, stateMap.get(row.id) ?? null);
      if (item.groupName) groupsSet.add(item.groupName);
      for (const t of item.tags) tagsSet.add(t);
      return item;
    });

    const enabledFilter =
      q.enabled !== undefined ? q.enabled === 'true' || q.enabled === '1' : undefined;
    const searchLower = q.search?.toLowerCase();

    const filtered = formatted.filter((item) => {
      if (q.status && item.currentState?.status !== q.status) return false;
      if (q.group && item.groupName !== q.group) return false;
      if (q.tag && !item.tags.includes(q.tag)) return false;
      if (enabledFilter !== undefined && item.enabled !== enabledFilter) return false;
      if (q.probeCapability && item.probeCapability !== q.probeCapability) return false;
      if (q.sourceStatus && item.sourceStatus !== q.sourceStatus) return false;
      if (searchLower) {
        const hay = `${item.name} ${item.host} ${item.sni ?? ''} ${item.groupName ?? ''}`.toLowerCase();
        if (!hay.includes(searchLower)) return false;
      }
      return true;
    });

    const paged = filtered.slice(q.offset, q.offset + q.limit);

    return ok(c, {
      total: filtered.length,
      limit: q.limit,
      offset: q.offset,
      items: paged,
      facets: {
        groups: [...groupsSet].sort(),
        tags: [...tagsSet].sort(),
      },
    });
  });

  app.post('/', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const body = await parseJsonBody(c, CreateNodeBodySchema);
    const nowMs = Date.now();

    const ep = createParsedEndpoint({
      name: body.name,
      host: body.host,
      port: body.port,
      sni: body.sni,
      protocolHint: body.protocolHint,
      networkHint: body.networkHint,
      transportFamily: body.transportFamily,
      tags: body.tags,
      groupName: body.groupName,
    });
    if (!ep) {
      throw new ApiError(400, 'VALIDATION_ERROR', 'Invalid host, port, or unsupported proxy type');
    }

    const existing = await db
      .select({ id: nodes.id })
      .from(nodes)
      .where(eq(nodes.identityKey, ep.identityKey))
      .get();
    if (existing) {
      throw new ApiError(409, 'NODE_EXISTS', 'A node with the same host, port, SNI, and transport already exists', {
        details: { existingId: existing.id, identityKey: ep.identityKey },
      });
    }

    const id = `node_${crypto.randomUUID()}`;
    const inserted = await db
      .insert(nodes)
      .values({
        id,
        name: ep.name,
        host: ep.host,
        port: ep.port,
        sni: ep.sni,
        endpointKey: ep.endpointKey,
        identityKey: ep.identityKey,
        transportFamily: ep.transportFamily,
        protocolHint: ep.protocolHint,
        probeCapability: ep.probeCapability,
        tagsJson: JSON.stringify(ep.tags ?? []),
        groupName: ep.groupName ?? null,
        sourceType: 'manual',
        sourceStatus: 'active',
        manualOverrideJson: null,
        enabled: body.enabled ? 1 : 0,
        createdAt: nowMs,
        updatedAt: nowMs,
      })
      .returning()
      .get();

    await recordAuditLog(db, {
      action: 'node.created',
      actor: auth.actor,
      targetType: 'node',
      targetId: id,
      detail: { endpointKey: ep.endpointKey, sourceType: 'manual' },
      nowMs,
    });

    return ok(c, formatNodeRow(inserted!), 201);
  });

  app.post('/import', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const body = await parseJsonBody(c, ImportNodesBodySchema);
    const nowMs = Date.now();

    let rawEndpoints: ParsedEndpoint[] = [];
    let strippedSecretCount = 0;
    let duplicateCount = 0;
    let format = 'endpoints';
    const warnings: string[] = [];

    if (body.rawText && body.rawText.trim().length > 0) {
      const parsed = parseSubscriptionWorker(body.rawText);
      if (parsed.unsupportedComplexYaml) {
        throw new ApiError(
          400,
          'UNSUPPORTED_COMPLEX_YAML',
          'Complex YAML anchors/tags are not supported in Worker mode; please parse in browser and submit pre-parsed endpoints.',
          { details: { warnings: parsed.warnings } },
        );
      }
      rawEndpoints = parsed.nodes;
      strippedSecretCount = parsed.strippedSecretCount;
      duplicateCount = parsed.duplicateCount;
      format = parsed.format;
      warnings.push(...parsed.warnings);
    } else if (body.endpoints) {
      const built: ParsedEndpoint[] = [];
      for (const item of body.endpoints) {
        const ep = createParsedEndpoint({
          name: item.name,
          host: item.host,
          port: item.port,
          sni: item.sni,
          protocolHint: item.protocolHint,
          networkHint: item.networkHint,
          transportFamily: item.transportFamily,
          tags: item.tags,
          groupName: item.groupName,
        });
        if (!ep) {
          warnings.push(`Skipped invalid endpoint: ${item.host}:${String(item.port)}`);
          continue;
        }
        built.push(ep);
      }
      const deduped = dedupeParsedEndpoints(built);
      rawEndpoints = deduped.nodes;
      duplicateCount = deduped.duplicateCount;
    }

    // Apply shared fallback groupName / tags if requested
    const normalizedEndpoints = rawEndpoints.map((ep) => {
      const mergedTags =
        ep.tags && ep.tags.length > 0
          ? ep.tags
          : body.tags && body.tags.length > 0
            ? [...new Set(body.tags)]
            : [];
      const mergedGroup =
        ep.groupName !== undefined && ep.groupName !== null
          ? ep.groupName
          : (body.groupName ?? null);
      return {
        ...ep,
        tags: mergedTags,
        groupName: mergedGroup,
      };
    });

    const existingByIdentity = new Map<string, typeof nodes.$inferSelect>();
    for (const keyChunk of chunkArray(
      normalizedEndpoints.map((e) => e.identityKey),
      D1_IN_CHUNK_SIZE,
    )) {
      const rows = await db
        .select()
        .from(nodes)
        .where(inArray(nodes.identityKey, keyChunk))
        .all();
      for (const r of rows) {
        existingByIdentity.set(r.identityKey, r);
      }
    }

    const toInsert = normalizedEndpoints.filter((ep) => !existingByIdentity.has(ep.identityKey));
    const skippedCount = normalizedEndpoints.length - toInsert.length;
    const insertedIds: string[] = [];

    if (toInsert.length > 0) {
      const stmts = chunkArray(toInsert, D1_NODE_INSERT_CHUNK_SIZE).map((chunk) =>
        db
          .insert(nodes)
          .values(
            chunk.map((ep) => ({
              id: `node_${crypto.randomUUID()}`,
              name: ep.name,
              host: ep.host,
              port: ep.port,
              sni: ep.sni,
              endpointKey: ep.endpointKey,
              identityKey: ep.identityKey,
              transportFamily: ep.transportFamily,
              protocolHint: ep.protocolHint,
              probeCapability: ep.probeCapability,
              tagsJson: JSON.stringify(ep.tags ?? []),
              groupName: ep.groupName ?? null,
              sourceType: 'manual',
              sourceStatus: 'active',
              manualOverrideJson: null,
              enabled: 1,
              createdAt: nowMs,
              updatedAt: nowMs,
            })),
          )
          .onConflictDoNothing({ target: nodes.identityKey })
          .returning({ id: nodes.id }),
      );

      for (const stmtChunk of chunkArray(stmts, 50)) {
        const [first, ...rest] = stmtChunk;
        if (first) {
          const results = await db.batch([first, ...rest]);
          for (const rows of results) {
            for (const row of rows) {
              insertedIds.push(row.id);
            }
          }
        }
      }
    }

    await recordAuditLog(db, {
      action: 'node.imported',
      actor: auth.actor,
      targetType: 'node',
      detail: {
        format,
        addedCount: insertedIds.length,
        skippedCount,
        duplicateCount,
        strippedSecretCount,
      },
      nowMs,
    });

    return ok(c, {
      addedCount: insertedIds.length,
      updatedCount: 0,
      skippedCount,
      duplicateCount,
      strippedSecretCount,
      format,
      warnings,
      insertedNodeIds: insertedIds,
    });
  });

  app.post('/check-now', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const body = await parseJsonBody(c, BatchCheckNowBodySchema);
    const uniqueNodeIds = [...new Set(body.nodeIds)];

    const foundIds = new Set<string>();
    for (const idChunk of chunkArray(uniqueNodeIds, D1_IN_CHUNK_SIZE)) {
      const rows = await db
        .select({ id: nodes.id })
        .from(nodes)
        .where(inArray(nodes.id, idChunk))
        .all();
      for (const r of rows) {
        foundIds.add(r.id);
      }
    }
    const existingIds = uniqueNodeIds.filter((id) => foundIds.has(id));
    if (existingIds.length === 0) {
      throw new ApiError(404, 'NOT_FOUND', `Node not found: ${uniqueNodeIds[0]}`);
    }

    try {
      const result = await triggerManualBatch(c.env, {
        type: 'manual_node',
        nodeIds: existingIds,
        planId: body.planId,
        stagesConfig: body.stagesConfig,
        enabledCheckTypes: body.enabledCheckTypes,
        checkStrategy: body.checkStrategy,
        pollingConfig: body.pollingConfig,
        thresholds: body.thresholds,
        mutateHysteresis: body.mutateHysteresis,
        sendNotifications: body.sendNotifications,
      });

      await recordAuditLog(db, {
        action: 'node.batch_check_now',
        actor: auth.actor,
        targetType: 'node',
        targetId: existingIds[0],
        detail: {
          batchId: result.batchId,
          nodeCount: existingIds.length,
          nodeIds: existingIds.slice(0, 20),
          mutateHysteresis: body.mutateHysteresis,
          sendNotifications: body.sendNotifications,
        },
      });

      return ok(
        c,
        { batchId: result.batchId, nodeIds: existingIds, nodeCount: existingIds.length },
        202,
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to trigger batch node check';
      if (/not found/i.test(msg)) {
        throw new ApiError(404, 'NOT_FOUND', msg);
      }
      if (/paused or unavailable/i.test(msg)) {
        throw new ApiError(409, 'PROVIDERS_UNAVAILABLE', msg);
      }
      throw err;
    }
  });

  app.get('/:id', async (c) => {
    const db = c.get('db');
    const id = c.req.param('id');

    const nodeRow = await db.select().from(nodes).where(eq(nodes.id, id)).get();
    if (!nodeRow) {
      throw new ApiError(404, 'NOT_FOUND', `Node not found: ${id}`);
    }

    const [currentState, planStateRows, subLinkRows] = await Promise.all([
      db.select().from(nodeCurrentStates).where(eq(nodeCurrentStates.nodeId, id)).get(),
      db
        .select({
          planState: nodePlanStates,
          planName: checkPlans.name,
        })
        .from(nodePlanStates)
        .leftJoin(checkPlans, eq(nodePlanStates.planId, checkPlans.id))
        .where(eq(nodePlanStates.nodeId, id))
        .all(),
      db
        .select({
          subscriptionId: subscriptionNodes.subscriptionId,
          subscriptionName: subscriptions.name,
          sourceName: subscriptionNodes.sourceName,
          lastSeenAt: subscriptionNodes.lastSeenAt,
          removedAt: subscriptionNodes.removedAt,
        })
        .from(subscriptionNodes)
        .leftJoin(subscriptions, eq(subscriptionNodes.subscriptionId, subscriptions.id))
        .where(eq(subscriptionNodes.nodeId, id))
        .all(),
    ]);

    const targetKeys = [
      ...new Set([
        nodeRow.endpointKey,
        nodeRow.host.toLowerCase(),
        `${nodeRow.endpointKey}|${(nodeRow.sni ?? '').toLowerCase()}`,
      ]),
    ];

    // Indexed lookup via idx_nbs_node_time(node_id, created_at) avoids scanning probe_observations
    // and surfaces fresh manual check-now observations even when node_current_states is unpolluted.
    const latestSummary = await db
      .select({
        batchId: nodeBatchSummaries.batchId,
        createdAt: nodeBatchSummaries.createdAt,
      })
      .from(nodeBatchSummaries)
      .where(eq(nodeBatchSummaries.nodeId, id))
      .orderBy(desc(nodeBatchSummaries.createdAt))
      .limit(1)
      .get();

    let latestBatchId = currentState?.lastBatchId ?? null;
    if (latestSummary) {
      const currentCheckedAt = currentState?.lastCheckedAt ?? 0;
      if (!latestBatchId || latestSummary.createdAt >= currentCheckedAt) {
        latestBatchId = latestSummary.batchId;
      }
    }

    const latestObservations = latestBatchId
      ? await db
          .select()
          .from(probeObservations)
          .where(
            and(
              eq(probeObservations.batchId, latestBatchId),
              inArray(probeObservations.targetKey, targetKeys),
            ),
          )
          .orderBy(desc(probeObservations.observedAt))
          .limit(100)
          .all()
      : [];

    return ok(c, {
      ...formatNodeRow(nodeRow, currentState ?? null),
      planStates: planStateRows.map((r) => ({
        planId: r.planState.planId,
        planName: r.planName ?? null,
        status: r.planState.status,
        rawCandidateStatus: r.planState.rawCandidateStatus,
        consecutiveAbnormalRounds: r.planState.consecutiveAbnormalRounds,
        consecutiveHealthyRounds: r.planState.consecutiveHealthyRounds,
        lastBatchId: r.planState.lastBatchId,
        lastCheckedAt: r.planState.lastCheckedAt,
        lastValidCheckAt: r.planState.lastValidCheckAt,
        lastStatusChangedAt: r.planState.lastStatusChangedAt,
        ruleVersion: r.planState.ruleVersion,
        explanationText: r.planState.explanationText,
        evidenceSummary: normalizeEvidenceSummary(
          parseJsonSafe(r.planState.evidenceSummaryJson, null),
        ),
      })),
      subscriptions: subLinkRows,
      latestObservations,
    });
  });

  app.patch('/:id', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');
    const body = await parseJsonBody(c, PatchNodeBodySchema);
    const nowMs = Date.now();

    const existing = await db.select().from(nodes).where(eq(nodes.id, id)).get();
    if (!existing) {
      throw new ApiError(404, 'NOT_FOUND', `Node not found: ${id}`);
    }

    const overridden = body.clearManualOverrides
      ? new Set<string>()
      : new Set<string>(parseManualOverrides(existing.manualOverrideJson));

    let nextHost = existing.host;
    if (body.host !== undefined) {
      const normalized = normalizeHost(body.host);
      if (!isValidHost(normalized)) {
        throw new ApiError(400, 'VALIDATION_ERROR', 'Invalid host');
      }
      nextHost = normalized;
    }

    const nextPort = body.port ?? existing.port;

    let nextSni = existing.sni;
    if (body.sni !== undefined) {
      if (body.sni === null || body.sni.trim().length === 0) {
        nextSni = null;
      } else {
        const normalized = normalizeSni(body.sni);
        if (!normalized) {
          throw new ApiError(400, 'VALIDATION_ERROR', 'Invalid SNI hostname');
        }
        nextSni = normalized;
      }
      if (!body.clearManualOverrides) {
        overridden.add('sni');
      }
    }

    let nextProtocolHint = existing.protocolHint;
    if (body.protocolHint !== undefined) {
      nextProtocolHint = normalizeProtocolHint(body.protocolHint);
      if (!body.clearManualOverrides) {
        overridden.add('protocolHint');
      }
    }

    const explicitTransport =
      body.transportFamily !== undefined
        ? body.transportFamily
        : body.protocolHint !== undefined
          ? undefined
          : existing.transportFamily === 'udp' || existing.transportFamily === 'tcp'
            ? existing.transportFamily
            : undefined;

    const { transportFamily: nextTransport, probeCapability: nextCapability } = classifyTransport(
      nextProtocolHint,
      null,
      explicitTransport,
    );

    const nextEndpointKey = buildEndpointKey(nextHost, nextPort);
    const nextIdentityKey = buildIdentityKey(nextHost, nextPort, nextSni, nextTransport);

    if (nextIdentityKey !== existing.identityKey) {
      const collision = await db
        .select({ id: nodes.id })
        .from(nodes)
        .where(eq(nodes.identityKey, nextIdentityKey))
        .get();
      if (collision && collision.id !== id) {
        throw new ApiError(
          409,
          'NODE_EXISTS',
          'Another node already uses the same host, port, SNI, and transport',
        );
      }
    }

    const nextName =
      body.name !== undefined ? sanitizeNodeName(body.name, nextEndpointKey) : existing.name;
    if (body.name !== undefined && !body.clearManualOverrides) {
      overridden.add('name');
    }

    let nextTagsJson = existing.tagsJson;
    if (body.tags !== undefined) {
      nextTagsJson = JSON.stringify([...new Set(body.tags)]);
      if (!body.clearManualOverrides) {
        overridden.add('tags');
      }
    }

    let nextGroupName = existing.groupName;
    if (body.groupName !== undefined) {
      nextGroupName = body.groupName ? body.groupName.trim() || null : null;
      if (!body.clearManualOverrides) {
        overridden.add('groupName');
      }
    }

    let nextEnabled = existing.enabled;
    if (body.enabled !== undefined) {
      nextEnabled = body.enabled ? 1 : 0;
      if (!body.clearManualOverrides) {
        overridden.add('enabled');
      }
    }

    const nextManualOverrideJson =
      overridden.size > 0 ? JSON.stringify([...overridden].sort()) : null;

    const updated = await db
      .update(nodes)
      .set({
        name: nextName,
        host: nextHost,
        port: nextPort,
        sni: nextSni,
        endpointKey: nextEndpointKey,
        identityKey: nextIdentityKey,
        transportFamily: nextTransport,
        protocolHint: nextProtocolHint,
        probeCapability: nextCapability,
        tagsJson: nextTagsJson,
        groupName: nextGroupName,
        enabled: nextEnabled,
        manualOverrideJson: nextManualOverrideJson,
        updatedAt: nowMs,
      })
      .where(eq(nodes.id, id))
      .returning()
      .get();

    const currentState = await db
      .select()
      .from(nodeCurrentStates)
      .where(eq(nodeCurrentStates.nodeId, id))
      .get();

    await recordAuditLog(db, {
      action: 'node.updated',
      actor: auth.actor,
      targetType: 'node',
      targetId: id,
      detail: { manualOverrides: [...overridden].sort() },
      nowMs,
    });

    return ok(c, formatNodeRow(updated!, currentState ?? null));
  });

  app.delete('/:id', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');

    const deleted = await db
      .delete(nodes)
      .where(eq(nodes.id, id))
      .returning({ id: nodes.id })
      .get();
    if (!deleted) {
      throw new ApiError(404, 'NOT_FOUND', `Node not found: ${id}`);
    }

    await recordAuditLog(db, {
      action: 'node.deleted',
      actor: auth.actor,
      targetType: 'node',
      targetId: id,
    });

    return ok(c, { deleted: true, id });
  });

  app.post('/:id/check-now', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');
    const body = await parseJsonBody(c, CheckNowBodySchema, { allowEmpty: true });

    const existing = await db.select({ id: nodes.id }).from(nodes).where(eq(nodes.id, id)).get();
    if (!existing) {
      throw new ApiError(404, 'NOT_FOUND', `Node not found: ${id}`);
    }

    try {
      const result = await triggerManualBatch(c.env, {
        type: 'manual_node',
        nodeId: id,
        planId: body.planId,
        stagesConfig: body.stagesConfig,
        enabledCheckTypes: body.enabledCheckTypes,
        checkStrategy: body.checkStrategy,
        pollingConfig: body.pollingConfig,
        thresholds: body.thresholds,
        mutateHysteresis: body.mutateHysteresis,
        sendNotifications: body.sendNotifications,
      });

      await recordAuditLog(db, {
        action: 'node.check_now',
        actor: auth.actor,
        targetType: 'node',
        targetId: id,
        detail: {
          batchId: result.batchId,
          mutateHysteresis: body.mutateHysteresis,
          sendNotifications: body.sendNotifications,
        },
      });

      return ok(c, { batchId: result.batchId, nodeId: id }, 202);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to trigger node check';
      if (/not found/i.test(msg)) {
        throw new ApiError(404, 'NOT_FOUND', msg);
      }
      if (/paused or unavailable/i.test(msg)) {
        throw new ApiError(409, 'PROVIDERS_UNAVAILABLE', msg);
      }
      throw err;
    }
  });

  app.get('/:id/history', async (c) => {
    const db = c.get('db');
    const id = c.req.param('id');
    const q = parseQuery(c, HistoryQuerySchema);

    const existing = await db.select({ id: nodes.id }).from(nodes).where(eq(nodes.id, id)).get();
    if (!existing) {
      throw new ApiError(404, 'NOT_FOUND', `Node not found: ${id}`);
    }

    const sinceDate = new Date(Date.now() - q.days * 86_400_000).toISOString().slice(0, 10);

    const summaryCond = q.planId
      ? and(eq(nodeBatchSummaries.nodeId, id), eq(nodeBatchSummaries.planId, q.planId))
      : eq(nodeBatchSummaries.nodeId, id);

    const [summaries, dailyStats] = await Promise.all([
      db
        .select()
        .from(nodeBatchSummaries)
        .where(summaryCond)
        .orderBy(desc(nodeBatchSummaries.createdAt))
        .limit(q.limit)
        .all(),
      db
        .select()
        .from(nodeDailyStats)
        .where(and(eq(nodeDailyStats.nodeId, id), gte(nodeDailyStats.statDate, sinceDate)))
        .orderBy(asc(nodeDailyStats.statDate))
        .all(),
    ]);

    return ok(c, {
      nodeId: id,
      summaries: summaries.map((s) => ({
        id: s.id,
        batchId: s.batchId,
        planId: s.planId,
        status: s.status,
        ruleVersion: s.ruleVersion,
        cnTcpSuccessRate: s.cnTcpSuccessRate,
        overseasTcpSuccessRate: s.overseasTcpSuccessRate,
        avgRttMs: s.avgRttMs,
        explanationText: s.explanationText,
        evidenceSummary: normalizeEvidenceSummary(parseJsonSafe(s.evidenceSummaryJson, null)),
        createdAt: s.createdAt,
      })),
      dailyStats,
    });
  });

  return app;
}
