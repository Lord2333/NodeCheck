import {
  CheckStrategySchema,
  CheckTypeSchema,
  IpProtocolSchema,
  IpProtocolSourceSchema,
  IpVersionOverrideSchema,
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
  inferIpProtocolHint,
  isValidHost,
  isValidIpv4,
  isValidIpv6,
  normalizeHost,
  normalizeNodeStatus,
  normalizeProtocolHint,
  normalizeSni,
  parseSubscriptionWorker,
  sanitizeNodeName,
  type GfwBlockScope,
  type IpProtocol,
  type IpProtocolSource,
  type IpVersionOverride,
  type NodeStatus,
  type ParsedEndpoint,
} from '@nodecheck/shared';
import { and, asc, desc, eq, gte, inArray, or, sql } from 'drizzle-orm';
import { Hono } from 'hono';
import { z } from 'zod';
import {
  checkBatches,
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
import {
  DEFAULT_DNS_CACHE_TTL_SEC,
  DEFAULT_DOH_TIMEOUT_MS,
  SubrequestBudget,
  queryDohRecords,
  resolveNodeIpProtocolFromDoh,
} from '../../dns/doh';
import {
  isAbnormalNodeStatus,
  normalizeEvidenceSummary,
  normalizeGfwBlockScope,
} from '../../engine/rollup';
import { enqueueDnsRefreshChunks } from '../../queue/handlers';
import { triggerManualBatch } from '../../scheduler/tick';
import { isPrivateOrReservedIp } from '../../security/ssrf';
import { parseManualOverrides } from '../../subscriptions/sync';
import {
  ApiError,
  type ApiAppEnv,
  chunkArray,
  loadRuntimeSettingsDoc,
  ok,
  parseJsonBody,
  parseJsonSafe,
  parseQuery,
  recordAuditLog,
} from '../helpers';

const D1_IN_CHUNK_SIZE = 50;
const D1_NODE_INSERT_CHUNK_SIZE = 3; // 3 * 27 cols = 81 bound params (< 100 D1 limit)
const MAX_RAW_IMPORT_BYTES = 512 * 1024;
const MAX_BATCH_DNS_SYNC_HOSTS = 10;
const BATCH_DNS_SYNC_BUDGET = 20;
const SINGLE_DNS_SYNC_BUDGET = 4;

const AuxDiagnosticPortsSchema = z.array(z.number().int().min(1).max(65535)).max(5);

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
  ipVersionOverride: IpVersionOverrideSchema.optional(),
  auxDiagnosticPorts: AuxDiagnosticPortsSchema.optional(),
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
    ipVersionOverride: IpVersionOverrideSchema.optional(),
    auxDiagnosticPorts: AuxDiagnosticPortsSchema.optional(),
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
  ipVersionOverride: IpVersionOverrideSchema.optional(),
  auxDiagnosticPorts: AuxDiagnosticPortsSchema.optional(),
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

const RefreshDnsBatchBodySchema = z.object({
  nodeIds: z.array(z.string().trim().min(1)).max(500).optional(),
});

const HistoryQuerySchema = z.object({
  days: z.coerce.number().int().min(1).max(365).default(30),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  planId: z.string().min(1).optional(),
});

function escapeLikePrefix(raw: string): string {
  return raw.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

function normalizeAuxPorts(raw: unknown): number[] {
  if (!Array.isArray(raw)) return [];
  const out: number[] = [];
  const seen = new Set<number>();
  for (const item of raw) {
    if (
      typeof item === 'number' &&
      Number.isInteger(item) &&
      item >= 1 &&
      item <= 65535 &&
      !seen.has(item)
    ) {
      seen.add(item);
      out.push(item);
      if (out.length >= 5) break;
    }
  }
  return out;
}

function normalizeStringList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter((v): v is string => typeof v === 'string');
}

function normalizeOverrideValue(raw: unknown): IpVersionOverride {
  const parsed = IpVersionOverrideSchema.safeParse(raw);
  return parsed.success ? parsed.data : 'auto';
}

function normalizeProtocolValue(raw: unknown): IpProtocol {
  const parsed = IpProtocolSchema.safeParse(raw);
  return parsed.success ? parsed.data : 'unknown';
}

function normalizeProtocolSourceValue(raw: unknown): IpProtocolSource {
  const parsed = IpProtocolSourceSchema.safeParse(raw);
  return parsed.success ? parsed.data : 'unknown';
}

function maskGfwBlockFields(
  status: NodeStatus,
  rawScope: unknown,
  rawHint: string | null | undefined,
): { gfwBlockScope: GfwBlockScope; remediationHint: string | null } {
  const canCarry = isAbnormalNodeStatus(status);
  return {
    gfwBlockScope: canCarry ? normalizeGfwBlockScope(rawScope) : 'none',
    remediationHint: canCarry ? (rawHint ?? null) : null,
  };
}

function mapOverrideToProtocol(override: Exclude<IpVersionOverride, 'auto'>): IpProtocol {
  if (override === 'ipv4') return 'ipv4';
  if (override === 'ipv6') return 'ipv6';
  return 'dual_stack';
}

function computeInitialProtocolColumns(input: {
  host: string;
  ipVersionOverride: IpVersionOverride;
  nowMs: number;
  defaultTtlSec?: number;
}): {
  ipVersionOverride: IpVersionOverride;
  detectedIpProtocol: IpProtocol;
  ipProtocolSource: IpProtocolSource;
  dnsResolvedIpv4Json: string;
  dnsResolvedIpv6Json: string;
  dnsCheckedAt: number | null;
  dnsTtlExpiresAt: number | null;
  dnsConflictWarning: string | null;
} {
  const ttlSec = input.defaultTtlSec ?? DEFAULT_DNS_CACHE_TTL_SEC;
  const hint = inferIpProtocolHint({ host: input.host });
  const isLiteral = hint.ipProtocolSource === 'literal';
  const isLiteralV6 = isLiteral && hint.detectedIpProtocol === 'ipv6';
  const isLiteralV4 = isLiteral && hint.detectedIpProtocol === 'ipv4';
  const isPublicLiteral = isLiteral && !isPrivateOrReservedIp(input.host);

  const ipv4Json = isLiteralV4 && isPublicLiteral ? JSON.stringify([input.host]) : '[]';
  const ipv6Json = isLiteralV6 && isPublicLiteral ? JSON.stringify([input.host]) : '[]';

  if (input.ipVersionOverride !== 'auto') {
    let conflictWarning: string | null = null;
    if (isLiteralV4 && input.ipVersionOverride !== 'ipv4') {
      conflictWarning = '已手动覆盖协议，但节点地址为字面 IPv4';
    } else if (isLiteralV6 && input.ipVersionOverride !== 'ipv6') {
      conflictWarning = '已手动覆盖协议，但节点地址为字面 IPv6';
    }
    return {
      ipVersionOverride: input.ipVersionOverride,
      detectedIpProtocol: mapOverrideToProtocol(input.ipVersionOverride),
      ipProtocolSource: 'manual_override',
      dnsResolvedIpv4Json: ipv4Json,
      dnsResolvedIpv6Json: ipv6Json,
      dnsCheckedAt: isLiteral ? input.nowMs : null,
      dnsTtlExpiresAt: isLiteral ? input.nowMs + ttlSec * 1000 : null,
      dnsConflictWarning: conflictWarning,
    };
  }

  if (isLiteralV4 || isLiteralV6) {
    return {
      ipVersionOverride: 'auto',
      detectedIpProtocol: isLiteralV6 ? 'ipv6' : 'ipv4',
      ipProtocolSource: 'literal',
      dnsResolvedIpv4Json: ipv4Json,
      dnsResolvedIpv6Json: ipv6Json,
      dnsCheckedAt: input.nowMs,
      dnsTtlExpiresAt: input.nowMs + ttlSec * 1000,
      dnsConflictWarning: null,
    };
  }

  return {
    ipVersionOverride: 'auto',
    detectedIpProtocol: 'unknown',
    ipProtocolSource: 'unknown',
    dnsResolvedIpv4Json: '[]',
    dnsResolvedIpv6Json: '[]',
    dnsCheckedAt: null,
    dnsTtlExpiresAt: null,
    dnsConflictWarning: null,
  };
}

function formatNodeRow(
  row: typeof nodes.$inferSelect,
  currentState?: typeof nodeCurrentStates.$inferSelect | null,
) {
  const tags = normalizeStringList(parseJsonSafe<unknown>(row.tagsJson, []));
  const manualOverrides = [...parseManualOverrides(row.manualOverrideJson)].sort();
  const dnsResolvedIpv4 = normalizeStringList(
    parseJsonSafe<unknown>(row.dnsResolvedIpv4Json, []),
  );
  const dnsResolvedIpv6 = normalizeStringList(
    parseJsonSafe<unknown>(row.dnsResolvedIpv6Json, []),
  );
  const auxDiagnosticPorts = normalizeAuxPorts(
    parseJsonSafe<unknown>(row.auxDiagnosticPortsJson, []),
  );
  const normalizedCurrentStatus = currentState
    ? normalizeNodeStatus(currentState.status)
    : null;
  const gfwFields =
    currentState && normalizedCurrentStatus
      ? maskGfwBlockFields(
          normalizedCurrentStatus,
          currentState.gfwBlockScope,
          currentState.remediationHint,
        )
      : null;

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
    tags,
    groupName: row.groupName,
    sourceType: row.sourceType,
    sourceStatus: row.sourceStatus,
    manualOverrides,
    enabled: row.enabled === 1,
    ipVersionOverride: normalizeOverrideValue(row.ipVersionOverride),
    detectedIpProtocol: normalizeProtocolValue(row.detectedIpProtocol),
    ipProtocolSource: normalizeProtocolSourceValue(row.ipProtocolSource),
    dnsResolvedIpv4,
    dnsResolvedIpv6,
    dnsCheckedAt: row.dnsCheckedAt ?? null,
    dnsTtlExpiresAt: row.dnsTtlExpiresAt ?? null,
    dnsConflictWarning: row.dnsConflictWarning ?? null,
    auxDiagnosticPorts,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    currentState:
      currentState && normalizedCurrentStatus && gfwFields
        ? {
            status: normalizedCurrentStatus,
            gfwBlockScope: gfwFields.gfwBlockScope,
            remediationHint: gfwFields.remediationHint,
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

    const ipVersionOverride = body.ipVersionOverride ?? 'auto';
    const auxPorts = normalizeAuxPorts(body.auxDiagnosticPorts ?? []);
    const protoCols = computeInitialProtocolColumns({
      host: ep.host,
      ipVersionOverride,
      nowMs,
    });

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
        ipVersionOverride: protoCols.ipVersionOverride,
        detectedIpProtocol: protoCols.detectedIpProtocol,
        ipProtocolSource: protoCols.ipProtocolSource,
        dnsResolvedIpv4Json: protoCols.dnsResolvedIpv4Json,
        dnsResolvedIpv6Json: protoCols.dnsResolvedIpv6Json,
        dnsCheckedAt: protoCols.dnsCheckedAt,
        dnsTtlExpiresAt: protoCols.dnsTtlExpiresAt,
        dnsConflictWarning: protoCols.dnsConflictWarning,
        auxDiagnosticPortsJson: JSON.stringify(auxPorts),
        createdAt: nowMs,
        updatedAt: nowMs,
      })
      .returning()
      .get();

    if (c.env.CHECK_QUEUE && !isValidIpv4(ep.host) && !isValidIpv6(ep.host)) {
      await enqueueDnsRefreshChunks(c.env.CHECK_QUEUE, [{ id, host: ep.host }]);
    }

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

    interface ImportEndpointWithMeta extends ParsedEndpoint {
      ipVersionOverride?: IpVersionOverride;
      auxDiagnosticPorts?: number[];
    }

    let rawEndpoints: ImportEndpointWithMeta[] = [];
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
      const metaByIdentity = new Map<
        string,
        { ipVersionOverride?: IpVersionOverride; auxDiagnosticPorts?: number[] }
      >();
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
        if (!metaByIdentity.has(ep.identityKey)) {
          metaByIdentity.set(ep.identityKey, {
            ipVersionOverride: item.ipVersionOverride,
            auxDiagnosticPorts: item.auxDiagnosticPorts,
          });
        }
        built.push(ep);
      }
      const deduped = dedupeParsedEndpoints(built);
      rawEndpoints = deduped.nodes.map((ep) => ({
        ...ep,
        ...(metaByIdentity.get(ep.identityKey) ?? {}),
      }));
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
    const insertedDomainTargets: Array<{ id: string; host: string }> = [];

    if (toInsert.length > 0) {
      const stmts = chunkArray(toInsert, D1_NODE_INSERT_CHUNK_SIZE).map((chunk) =>
        db
          .insert(nodes)
          .values(
            chunk.map((ep) => {
              const protoCols = computeInitialProtocolColumns({
                host: ep.host,
                ipVersionOverride: ep.ipVersionOverride ?? 'auto',
                nowMs,
              });
              const auxPorts = normalizeAuxPorts(ep.auxDiagnosticPorts ?? []);
              return {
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
                ipVersionOverride: protoCols.ipVersionOverride,
                detectedIpProtocol: protoCols.detectedIpProtocol,
                ipProtocolSource: protoCols.ipProtocolSource,
                dnsResolvedIpv4Json: protoCols.dnsResolvedIpv4Json,
                dnsResolvedIpv6Json: protoCols.dnsResolvedIpv6Json,
                dnsCheckedAt: protoCols.dnsCheckedAt,
                dnsTtlExpiresAt: protoCols.dnsTtlExpiresAt,
                dnsConflictWarning: protoCols.dnsConflictWarning,
                auxDiagnosticPortsJson: JSON.stringify(auxPorts),
                createdAt: nowMs,
                updatedAt: nowMs,
              };
            }),
          )
          .onConflictDoNothing({ target: nodes.identityKey })
          .returning({ id: nodes.id, host: nodes.host }),
      );

      for (const stmtChunk of chunkArray(stmts, 50)) {
        const [first, ...rest] = stmtChunk;
        if (first) {
          const results = await db.batch([first, ...rest]);
          for (const rows of results) {
            for (const row of rows) {
              insertedIds.push(row.id);
              if (!isValidIpv4(row.host) && !isValidIpv6(row.host)) {
                insertedDomainTargets.push({ id: row.id, host: row.host });
              }
            }
          }
        }
      }
    }

    if (c.env.CHECK_QUEUE && insertedDomainTargets.length > 0) {
      await enqueueDnsRefreshChunks(c.env.CHECK_QUEUE, insertedDomainTargets);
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

  app.post('/refresh-dns-batch', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const body = await parseJsonBody(c, RefreshDnsBatchBodySchema, { allowEmpty: true });
    const nowMs = Date.now();
    const runtime = await loadRuntimeSettingsDoc(db);

    const targetRows: Array<typeof nodes.$inferSelect> = [];
    if (body.nodeIds && body.nodeIds.length > 0) {
      const uniqueIds = [...new Set(body.nodeIds)];
      for (const idChunk of chunkArray(uniqueIds, D1_IN_CHUNK_SIZE)) {
        const rows = await db.select().from(nodes).where(inArray(nodes.id, idChunk)).all();
        targetRows.push(...rows);
      }
    } else {
      const activeRows = await db
        .select()
        .from(nodes)
        .where(and(eq(nodes.enabled, 1), eq(nodes.sourceStatus, 'active')))
        .all();
      targetRows.push(...activeRows);
    }

    const literalRows: Array<typeof nodes.$inferSelect> = [];
    const domainRowsByHost = new Map<string, Array<typeof nodes.$inferSelect>>();
    const uniqueDomainHosts: string[] = [];

    for (const row of targetRows) {
      const normHost = normalizeHost(row.host);
      if (isValidIpv4(normHost) || isValidIpv6(normHost)) {
        literalRows.push(row);
      } else {
        const existingBucket = domainRowsByHost.get(normHost);
        if (existingBucket) {
          existingBucket.push(row);
        } else {
          domainRowsByHost.set(normHost, [row]);
          uniqueDomainHosts.push(normHost);
        }
      }
    }

    const budget = new SubrequestBudget(BATCH_DNS_SYNC_BUDGET);
    function buildNodeDnsUpdateStmt(
      nodeId: string,
      resolved: ReturnType<typeof resolveNodeIpProtocolFromDoh>,
    ) {
      return db
        .update(nodes)
        .set({
          detectedIpProtocol: resolved.detectedIpProtocol,
          ipProtocolSource: resolved.ipProtocolSource,
          dnsResolvedIpv4Json: JSON.stringify(resolved.ipv4Addresses),
          dnsResolvedIpv6Json: JSON.stringify(resolved.ipv6Addresses),
          dnsCheckedAt: resolved.checkedAt,
          dnsTtlExpiresAt: resolved.ttlExpiresAt,
          dnsConflictWarning: resolved.conflictWarning,
          updatedAt: nowMs,
        })
        .where(eq(nodes.id, nodeId));
    }
    function buildNodeDnsFailurePreserveStmt(
      nodeId: string,
      warnMsg: string,
      retryAt: number,
    ) {
      return db
        .update(nodes)
        .set({
          dnsCheckedAt: nowMs,
          dnsTtlExpiresAt: retryAt,
          dnsConflictWarning: warnMsg,
          updatedAt: nowMs,
        })
        .where(eq(nodes.id, nodeId));
    }
    const updateStmts: Array<
      | ReturnType<typeof buildNodeDnsUpdateStmt>
      | ReturnType<typeof buildNodeDnsFailurePreserveStmt>
    > = [];

    let refreshedCount = 0;
    let refreshedHostCount = 0;
    let failedCount = 0;
    let failedHostCount = 0;

    // Literal IPs resolve with 0 DoH subrequests
    for (const row of literalRows) {
      const dohResult = await queryDohRecords(row.host, {
        endpoints: runtime.dohEndpoints,
        budget,
        timeoutMs: DEFAULT_DOH_TIMEOUT_MS,
      });
      const resolved = resolveNodeIpProtocolFromDoh(
        {
          host: row.host,
          name: row.name,
          tags: normalizeStringList(parseJsonSafe<unknown>(row.tagsJson, [])),
          ipVersionOverride: normalizeOverrideValue(row.ipVersionOverride),
        },
        dohResult,
        nowMs,
        runtime.dnsCacheDefaultTtlSec,
      );
      updateStmts.push(buildNodeDnsUpdateStmt(row.id, resolved));
      refreshedCount += 1;
    }

    // Up to 10 unique domain hosts synchronously within SubrequestBudget(20)
    const deferredHosts: string[] = [];
    for (let i = 0; i < uniqueDomainHosts.length; i += 1) {
      const host = uniqueDomainHosts[i]!;
      if (
        refreshedHostCount + failedHostCount >= MAX_BATCH_DNS_SYNC_HOSTS ||
        budget.remaining() < 2
      ) {
        deferredHosts.push(host);
        continue;
      }

      const dohResult = await queryDohRecords(host, {
        endpoints: runtime.dohEndpoints,
        budget,
        timeoutMs: DEFAULT_DOH_TIMEOUT_MS,
      });
      if (dohResult.budgetExhausted) {
        deferredHosts.push(host);
        continue;
      }

      const bucket = domainRowsByHost.get(host) ?? [];
      if (!dohResult.ok) {
        failedHostCount += 1;
        const warnMsg = `DoH 刷新失败（${dohResult.error ?? 'unknown error'}），已保留上次有效解析缓存`;
        const retryAt = nowMs + 300_000;
        for (const row of bucket) {
          failedCount += 1;
          if (row.detectedIpProtocol !== 'unknown') {
            updateStmts.push(buildNodeDnsFailurePreserveStmt(row.id, warnMsg, retryAt));
          } else {
            const resolved = resolveNodeIpProtocolFromDoh(
              {
                host: row.host,
                name: row.name,
                tags: normalizeStringList(parseJsonSafe<unknown>(row.tagsJson, [])),
                ipVersionOverride: normalizeOverrideValue(row.ipVersionOverride),
              },
              dohResult,
              nowMs,
              runtime.dnsCacheDefaultTtlSec,
            );
            updateStmts.push(buildNodeDnsUpdateStmt(row.id, resolved));
          }
        }
        continue;
      }

      refreshedHostCount += 1;
      for (const row of bucket) {
        const resolved = resolveNodeIpProtocolFromDoh(
          {
            host: row.host,
            name: row.name,
            tags: normalizeStringList(parseJsonSafe<unknown>(row.tagsJson, [])),
            ipVersionOverride: normalizeOverrideValue(row.ipVersionOverride),
          },
          dohResult,
          nowMs,
          runtime.dnsCacheDefaultTtlSec,
        );
        updateStmts.push(buildNodeDnsUpdateStmt(row.id, resolved));
        refreshedCount += 1;
      }
    }

    for (const stmtChunk of chunkArray(updateStmts, 50)) {
      const [first, ...rest] = stmtChunk;
      if (first) {
        await db.batch([first, ...rest]);
      }
    }

    let queuedCount = 0;
    let queuedHostCount = 0;
    if (deferredHosts.length > 0 && c.env.CHECK_QUEUE) {
      const deferredTargets = deferredHosts.flatMap((host) =>
        (domainRowsByHost.get(host) ?? []).map((row) => ({ id: row.id, host: row.host })),
      );
      if (deferredTargets.length > 0) {
        await enqueueDnsRefreshChunks(c.env.CHECK_QUEUE, deferredTargets, { force: true });
        queuedCount = deferredTargets.length;
        queuedHostCount = deferredHosts.length;
      }
    }

    await recordAuditLog(db, {
      action: 'node.dns_refreshed_batch',
      actor: auth.actor,
      targetType: 'node',
      detail: {
        totalTargets: targetRows.length,
        refreshedCount,
        failedCount,
        queuedCount,
        refreshedHostCount,
        failedHostCount,
        queuedHostCount,
        subrequestsUsed: budget.used,
      },
      nowMs,
    });

    return ok(c, {
      refreshedCount,
      failedCount,
      queuedCount,
      totalTargets: targetRows.length,
      refreshedHostCount,
      failedHostCount,
      queuedHostCount,
      subrequestsUsed: budget.used,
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
    const auxPrefix = `aux:${nodeRow.endpointKey}|`;
    const auxLikePattern = `${escapeLikePrefix(auxPrefix)}%`;

    // Indexed lookup via idx_nbs_node_time(node_id, created_at) avoids scanning probe_observations,
    // surfaces fresh manual check-now observations, and reconciles pre-patch manual summaries
    // so the detail header and history table never contradict each other.
    const latestSummary = await db
      .select({
        batchId: nodeBatchSummaries.batchId,
        planId: nodeBatchSummaries.planId,
        status: nodeBatchSummaries.status,
        gfwBlockScope: nodeBatchSummaries.gfwBlockScope,
        remediationHint: nodeBatchSummaries.remediationHint,
        ruleVersion: nodeBatchSummaries.ruleVersion,
        explanationText: nodeBatchSummaries.explanationText,
        evidenceSummaryJson: nodeBatchSummaries.evidenceSummaryJson,
        createdAt: nodeBatchSummaries.createdAt,
        triggerType: checkBatches.triggerType,
        mutateHysteresis: checkBatches.mutateHysteresis,
      })
      .from(nodeBatchSummaries)
      .leftJoin(checkBatches, eq(checkBatches.id, nodeBatchSummaries.batchId))
      .where(eq(nodeBatchSummaries.nodeId, id))
      .orderBy(desc(nodeBatchSummaries.createdAt))
      .limit(1)
      .get();

    const isNewerManualSummary = Boolean(
      latestSummary &&
        (latestSummary.triggerType === 'manual_node' ||
          latestSummary.triggerType === 'manual_plan') &&
        (latestSummary.mutateHysteresis === 0 || latestSummary.planId === null) &&
        latestSummary.batchId !== currentState?.lastBatchId &&
        latestSummary.createdAt > (currentState?.lastCheckedAt ?? 0),
    );

    const effectiveCurrentState: typeof nodeCurrentStates.$inferSelect | null =
      isNewerManualSummary && latestSummary
        ? {
            nodeId: id,
            status: latestSummary.status,
            gfwBlockScope: latestSummary.gfwBlockScope,
            remediationHint: latestSummary.remediationHint,
            sourcePlanId: null,
            lastBatchId: latestSummary.batchId,
            lastCheckedAt: latestSummary.createdAt,
            lastValidCheckAt:
              normalizeNodeStatus(latestSummary.status) !== 'check_error_indeterminate'
                ? latestSummary.createdAt
                : (currentState?.lastValidCheckAt ?? null),
            lastStatusChangedAt:
              currentState &&
              normalizeNodeStatus(currentState.status) === normalizeNodeStatus(latestSummary.status)
                ? (currentState.lastStatusChangedAt ?? latestSummary.createdAt)
                : latestSummary.createdAt,
            ruleVersion: latestSummary.ruleVersion,
            explanationText: latestSummary.explanationText,
            evidenceSummaryJson: latestSummary.evidenceSummaryJson,
          }
        : (currentState ?? null);

    let latestBatchId = effectiveCurrentState?.lastBatchId ?? null;
    if (latestSummary) {
      const currentCheckedAt = effectiveCurrentState?.lastCheckedAt ?? 0;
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
              or(
                inArray(probeObservations.targetKey, targetKeys),
                sql`${probeObservations.targetKey} LIKE ${auxLikePattern} ESCAPE '\\'`,
              ),
            ),
          )
          .orderBy(desc(probeObservations.observedAt))
          .limit(120)
          .all()
      : [];

    const auxObservations = latestObservations.filter((obs) =>
      obs.targetKey.startsWith(auxPrefix),
    );

    return ok(c, {
      ...formatNodeRow(nodeRow, effectiveCurrentState),
      planStates: planStateRows.map((r) => {
        const psStatus = normalizeNodeStatus(r.planState.status);
        const psGfw = maskGfwBlockFields(
          psStatus,
          r.planState.gfwBlockScope,
          r.planState.remediationHint,
        );
        return {
          planId: r.planState.planId,
          planName: r.planName ?? null,
          status: psStatus,
          gfwBlockScope: psGfw.gfwBlockScope,
          remediationHint: psGfw.remediationHint,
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
        };
      }),
      subscriptions: subLinkRows,
      latestObservations,
      auxObservations,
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

    const prevIpVersionOverride = normalizeOverrideValue(existing.ipVersionOverride);
    let nextIpVersionOverride = prevIpVersionOverride;
    if (body.ipVersionOverride !== undefined) {
      nextIpVersionOverride = body.ipVersionOverride;
      if (!body.clearManualOverrides) {
        overridden.add('ipVersionOverride');
      }
    }

    let nextAuxDiagnosticPortsJson = existing.auxDiagnosticPortsJson;
    if (body.auxDiagnosticPorts !== undefined) {
      nextAuxDiagnosticPortsJson = JSON.stringify(normalizeAuxPorts(body.auxDiagnosticPorts));
      if (!body.clearManualOverrides) {
        overridden.add('auxDiagnosticPorts');
      }
    }

    const hostChanged = nextHost !== existing.host;
    const overrideChanged = nextIpVersionOverride !== prevIpVersionOverride;

    let nextDetectedIpProtocol = existing.detectedIpProtocol;
    let nextIpProtocolSource = existing.ipProtocolSource;
    let nextDnsResolvedIpv4Json = existing.dnsResolvedIpv4Json;
    let nextDnsResolvedIpv6Json = existing.dnsResolvedIpv6Json;
    let nextDnsCheckedAt = existing.dnsCheckedAt;
    let nextDnsTtlExpiresAt = existing.dnsTtlExpiresAt;
    let nextDnsConflictWarning = existing.dnsConflictWarning;

    if (hostChanged) {
      const protoCols = computeInitialProtocolColumns({
        host: nextHost,
        ipVersionOverride: nextIpVersionOverride,
        nowMs,
      });
      nextDetectedIpProtocol = protoCols.detectedIpProtocol;
      nextIpProtocolSource = protoCols.ipProtocolSource;
      nextDnsResolvedIpv4Json = protoCols.dnsResolvedIpv4Json;
      nextDnsResolvedIpv6Json = protoCols.dnsResolvedIpv6Json;
      nextDnsCheckedAt = protoCols.dnsCheckedAt;
      nextDnsTtlExpiresAt = protoCols.dnsTtlExpiresAt;
      nextDnsConflictWarning = protoCols.dnsConflictWarning;
    } else if (overrideChanged) {
      const cachedV4 = normalizeStringList(parseJsonSafe<unknown>(existing.dnsResolvedIpv4Json, []));
      const cachedV6 = normalizeStringList(parseJsonSafe<unknown>(existing.dnsResolvedIpv6Json, []));
      const isLiteralHost = isValidIpv4(nextHost) || isValidIpv6(nextHost);

      if (isLiteralHost || cachedV4.length > 0 || cachedV6.length > 0) {
        const recomputed = resolveNodeIpProtocolFromDoh(
          {
            host: nextHost,
            name: nextName,
            tags: normalizeStringList(parseJsonSafe<unknown>(nextTagsJson, [])),
            ipVersionOverride: nextIpVersionOverride,
          },
          {
            ok: true,
            ipv4: cachedV4,
            ipv6: cachedV6,
            minTtlSec: null,
          },
          existing.dnsCheckedAt ?? nowMs,
        );
        nextDetectedIpProtocol = recomputed.detectedIpProtocol;
        nextIpProtocolSource = recomputed.ipProtocolSource;
        nextDnsConflictWarning = recomputed.conflictWarning;
      } else if (nextIpVersionOverride !== 'auto') {
        nextDetectedIpProtocol = mapOverrideToProtocol(nextIpVersionOverride);
        nextIpProtocolSource = 'manual_override';
        nextDnsConflictWarning = null;
      } else {
        nextDetectedIpProtocol = 'unknown';
        nextIpProtocolSource = 'unknown';
        nextDnsConflictWarning = null;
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
        ipVersionOverride: nextIpVersionOverride,
        detectedIpProtocol: nextDetectedIpProtocol,
        ipProtocolSource: nextIpProtocolSource,
        dnsResolvedIpv4Json: nextDnsResolvedIpv4Json,
        dnsResolvedIpv6Json: nextDnsResolvedIpv6Json,
        dnsCheckedAt: nextDnsCheckedAt,
        dnsTtlExpiresAt: nextDnsTtlExpiresAt,
        dnsConflictWarning: nextDnsConflictWarning,
        auxDiagnosticPortsJson: nextAuxDiagnosticPortsJson,
        manualOverrideJson: nextManualOverrideJson,
        updatedAt: nowMs,
      })
      .where(eq(nodes.id, id))
      .returning()
      .get();

    if (hostChanged && c.env.CHECK_QUEUE && !isValidIpv4(nextHost) && !isValidIpv6(nextHost)) {
      await enqueueDnsRefreshChunks(c.env.CHECK_QUEUE, [{ id, host: nextHost }], { force: true });
    }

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

  app.post('/:id/refresh-dns', async (c) => {
    const db = c.get('db');
    const auth = c.get('auth')!;
    const id = c.req.param('id');
    const nowMs = Date.now();

    const nodeRow = await db.select().from(nodes).where(eq(nodes.id, id)).get();
    if (!nodeRow) {
      throw new ApiError(404, 'NOT_FOUND', `Node not found: ${id}`);
    }

    const runtime = await loadRuntimeSettingsDoc(db);
    const budget = new SubrequestBudget(SINGLE_DNS_SYNC_BUDGET);
    const dohResult = await queryDohRecords(nodeRow.host, {
      endpoints: runtime.dohEndpoints,
      budget,
      timeoutMs: DEFAULT_DOH_TIMEOUT_MS,
    });

    const resolved = resolveNodeIpProtocolFromDoh(
      {
        host: nodeRow.host,
        name: nodeRow.name,
        tags: normalizeStringList(parseJsonSafe<unknown>(nodeRow.tagsJson, [])),
        ipVersionOverride: normalizeOverrideValue(nodeRow.ipVersionOverride),
      },
      dohResult,
      nowMs,
      runtime.dnsCacheDefaultTtlSec,
    );

    const updated = await db
      .update(nodes)
      .set({
        detectedIpProtocol: resolved.detectedIpProtocol,
        ipProtocolSource: resolved.ipProtocolSource,
        dnsResolvedIpv4Json: JSON.stringify(resolved.ipv4Addresses),
        dnsResolvedIpv6Json: JSON.stringify(resolved.ipv6Addresses),
        dnsCheckedAt: resolved.checkedAt,
        dnsTtlExpiresAt: resolved.ttlExpiresAt,
        dnsConflictWarning: resolved.conflictWarning,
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
      action: 'node.dns_refreshed',
      actor: auth.actor,
      targetType: 'node',
      targetId: id,
      detail: {
        detectedIpProtocol: resolved.detectedIpProtocol,
        ipProtocolSource: resolved.ipProtocolSource,
        dohOk: dohResult.ok,
        subrequestsUsed: budget.used,
      },
      nowMs,
    });

    return ok(c, {
      node: formatNodeRow(updated!, currentState ?? null),
      dohOk: dohResult.ok,
      dohEndpoint: dohResult.endpoint ?? null,
      dohError: dohResult.error ?? null,
      subrequestsUsed: budget.used,
      detectedIpProtocol: resolved.detectedIpProtocol,
      ipProtocolSource: resolved.ipProtocolSource,
      dnsResolvedIpv4: resolved.ipv4Addresses,
      dnsResolvedIpv6: resolved.ipv6Addresses,
      dnsCheckedAt: resolved.checkedAt,
      dnsTtlExpiresAt: resolved.ttlExpiresAt,
      dnsConflictWarning: resolved.conflictWarning,
    });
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
      summaries: summaries.map((s) => {
        const sStatus = normalizeNodeStatus(s.status);
        const sGfw = maskGfwBlockFields(sStatus, s.gfwBlockScope, s.remediationHint);
        return {
          id: s.id,
          batchId: s.batchId,
          planId: s.planId,
          status: sStatus,
          gfwBlockScope: sGfw.gfwBlockScope,
          remediationHint: sGfw.remediationHint,
          ruleVersion: s.ruleVersion,
          cnTcpSuccessRate: s.cnTcpSuccessRate,
          overseasTcpSuccessRate: s.overseasTcpSuccessRate,
          avgRttMs: s.avgRttMs,
          explanationText: s.explanationText,
          evidenceSummary: normalizeEvidenceSummary(parseJsonSafe(s.evidenceSummaryJson, null)),
          createdAt: s.createdAt,
        };
      }),
      dailyStats,
    });
  });

  return app;
}
