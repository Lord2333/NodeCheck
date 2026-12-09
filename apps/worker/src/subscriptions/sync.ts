import {
  inferIpProtocolHint,
  isValidIpv4,
  isValidIpv6,
  normalizeHost,
  parseSubscriptionWorker,
  type ParsedEndpoint,
} from '@nodecheck/shared';
import { and, eq, inArray, isNull, ne, sql } from 'drizzle-orm';
import type { AppDb } from '../db/client';
import { nodes, subscriptionNodes, subscriptions } from '../db/schema';
import { decryptSecret, sha256Hex } from '../security/crypto';
import { createLogger, redactSensitive } from '../security/redact';
import { isPrivateOrReservedIp, safeFetchWithRedirects } from '../security/ssrf';

export const DEFAULT_SUBSCRIPTION_MAX_BYTES = 512 * 1024;
export const DEFAULT_SUBSCRIPTION_TIMEOUT_MS = 8_000;
export const DEFAULT_SUBSCRIPTION_MAX_REDIRECTS = 3;

const D1_IN_CHUNK_SIZE = 50;
const D1_NODE_INSERT_CHUNK_SIZE = 3; // 3 rows * 27 cols = 81 bound params (< 100 D1 limit)
const D1_LINK_UPSERT_CHUNK_SIZE = 15; // 15 rows * 5 cols + 2 set params = 77 (< 100 D1 limit)
const D1_BATCH_STMT_CHUNK_SIZE = 50;
const MAX_ERROR_MESSAGE_LENGTH = 500;

const logger = createLogger('subscriptions.sync');

export interface SubscriptionSyncEnv {
  APP_MASTER_KEY: string;
}

export interface SyncSubscriptionOptions {
  fetchImpl?: typeof fetch;
  maxBytes?: number;
  timeoutMs?: number;
  maxRedirects?: number;
  nowMs?: number;
}

export type SubscriptionSyncStatus = 'ok' | 'skipped_too_large' | 'error';

export interface SubscriptionSyncResult {
  subscriptionId: string;
  status: SubscriptionSyncStatus;
  shortCircuited: boolean;
  nodeCount: number;
  addedCount: number;
  updatedCount: number;
  removedLinkCount: number;
  markedRemovedFromSourceCount: number;
  restoredCount: number;
  strippedSecretCount: number;
  addedDomainTargets: Array<{ id: string; host: string }>;
  warnings: string[];
  error: string | null;
}

type OverrideField =
  | 'name'
  | 'tags'
  | 'groupName'
  | 'sni'
  | 'enabled'
  | 'protocolHint'
  | 'ipVersionOverride'
  | 'auxDiagnosticPorts';

const OVERRIDE_FIELD_ALIASES: Record<string, OverrideField> = {
  name: 'name',
  tags: 'tags',
  tagsjson: 'tags',
  tags_json: 'tags',
  groupname: 'groupName',
  group_name: 'groupName',
  sni: 'sni',
  enabled: 'enabled',
  protocolhint: 'protocolHint',
  protocol_hint: 'protocolHint',
  ipversionoverride: 'ipVersionOverride',
  ip_version_override: 'ipVersionOverride',
  auxdiagnosticports: 'auxDiagnosticPorts',
  aux_diagnostic_ports: 'auxDiagnosticPorts',
  aux_diagnostic_ports_json: 'auxDiagnosticPorts',
};

function chunkArray<T>(items: readonly T[], size: number): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    chunks.push(items.slice(i, i + size));
  }
  return chunks;
}

function isMaxBytesError(err: unknown): boolean {
  return err instanceof Error && /exceed(?:s|ed)\s+maxBytes\s+limit/i.test(err.message);
}

function sanitizeSyncError(err: unknown, rawUrl?: string): string {
  let msg = err instanceof Error ? err.message : String(err);

  if (rawUrl) {
    if (msg.includes(rawUrl)) {
      msg = msg.split(rawUrl).join('[REDACTED_URL]');
    }
    try {
      const parsed = new URL(rawUrl);
      const candidates = [
        parsed.href,
        parsed.search.length > 1 ? parsed.search : '',
        parsed.search.length > 1 ? parsed.search.slice(1) : '',
        parsed.pathname.length > 1 ? `${parsed.origin}${parsed.pathname}` : '',
        parsed.pathname.length > 1 ? parsed.pathname : '',
        parsed.password,
        parsed.username,
      ].filter((s) => s.length > 0);
      for (const [k, v] of parsed.searchParams.entries()) {
        if (v.length > 0) {
          candidates.push(`${k}=${v}`);
        }
      }
      for (const secretPart of candidates) {
        if (msg.includes(secretPart)) {
          msg = msg.split(secretPart).join('[REDACTED]');
        }
      }
    } catch {
      // rawUrl was not parseable as URL; direct literal replacement above already ran
    }
  }

  const redacted = String(redactSensitive(msg)).trim();
  const safe = redacted.length > 0 ? redacted : 'Subscription sync failed';
  return safe.length > MAX_ERROR_MESSAGE_LENGTH
    ? `${safe.slice(0, MAX_ERROR_MESSAGE_LENGTH - 3)}...`
    : safe;
}

function addNormalizedOverrideKey(target: Set<OverrideField>, rawKey: string): void {
  const normalized = OVERRIDE_FIELD_ALIASES[rawKey.trim().toLowerCase()];
  if (normalized) {
    target.add(normalized);
  }
}

export function parseManualOverrides(manualOverrideJson: string | null): Set<OverrideField> {
  const overridden = new Set<OverrideField>();
  if (!manualOverrideJson) {
    return overridden;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(manualOverrideJson);
  } catch {
    return overridden;
  }

  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (typeof item === 'string') {
        addNormalizedOverrideKey(overridden, item);
      }
    }
    return overridden;
  }

  if (typeof parsed === 'object' && parsed !== null) {
    const record = parsed as Record<string, unknown>;
    if (Array.isArray(record.fields)) {
      for (const item of record.fields) {
        if (typeof item === 'string') {
          addNormalizedOverrideKey(overridden, item);
        }
      }
    }
    for (const [key, val] of Object.entries(record)) {
      if (key === 'fields') continue;
      if (val !== false && val !== null && val !== undefined) {
        addNormalizedOverrideKey(overridden, key);
      }
    }
  }

  return overridden;
}

export async function syncSubscription(
  db: AppDb,
  env: SubscriptionSyncEnv,
  subscriptionId: string,
  opts?: SyncSubscriptionOptions,
): Promise<SubscriptionSyncResult> {
  const nowMs = opts?.nowMs ?? Date.now();
  const maxBytes = opts?.maxBytes ?? DEFAULT_SUBSCRIPTION_MAX_BYTES;
  const timeoutMs = opts?.timeoutMs ?? DEFAULT_SUBSCRIPTION_TIMEOUT_MS;
  const maxRedirects = opts?.maxRedirects ?? DEFAULT_SUBSCRIPTION_MAX_REDIRECTS;

  const sub = await db
    .select()
    .from(subscriptions)
    .where(eq(subscriptions.id, subscriptionId))
    .get();

  if (!sub) {
    throw new Error(`Subscription not found: ${subscriptionId}`);
  }

  const recordFailure = async (
    status: 'skipped_too_large' | 'error',
    safeError: string,
    warnings: string[] = [],
  ): Promise<SubscriptionSyncResult> => {
    await db
      .update(subscriptions)
      .set({
        lastSyncStatus: status,
        lastSyncError: safeError,
        lastSyncAt: nowMs,
        updatedAt: nowMs,
      })
      .where(eq(subscriptions.id, subscriptionId));

    return {
      subscriptionId,
      status,
      shortCircuited: false,
      nodeCount: sub.nodeCount,
      addedCount: 0,
      updatedCount: 0,
      removedLinkCount: 0,
      markedRemovedFromSourceCount: 0,
      restoredCount: 0,
      strippedSecretCount: 0,
      addedDomainTargets: [],
      warnings,
      error: safeError,
    };
  };

  let decryptedUrl: string;
  try {
    decryptedUrl = await decryptSecret(
      env.APP_MASTER_KEY,
      sub.urlEncrypted,
      `subscriptions:${sub.id}:url`,
    );
  } catch (err) {
    const safeError = 'Failed to decrypt subscription URL';
    logger.error('subscription url decrypt failed', {
      subscriptionId,
      reason: err instanceof Error ? err.name : 'unknown',
    });
    return recordFailure('error', safeError);
  }

  let bodyText: string;
  try {
    const fetched = await safeFetchWithRedirects(decryptedUrl, {
      maxBytes,
      timeoutMs,
      maxRedirects,
      fetchImpl: opts?.fetchImpl,
    });
    if (!fetched.response.ok) {
      throw new Error(`Upstream subscription returned HTTP ${fetched.response.status}`);
    }
    bodyText = fetched.bodyText;
  } catch (err) {
    if (isMaxBytesError(err)) {
      const safeError = `Subscription response exceeded ${maxBytes} byte limit; please use browser import`;
      logger.warn('subscription skipped too large', { subscriptionId, maxBytes });
      return recordFailure('skipped_too_large', safeError);
    }
    const safeError = sanitizeSyncError(err, decryptedUrl);
    logger.warn('subscription fetch failed', { subscriptionId, error: safeError });
    return recordFailure('error', safeError);
  }

  const contentHash = await sha256Hex(bodyText);
  if (sub.lastContentHash !== null && sub.lastContentHash === contentHash) {
    await db
      .update(subscriptions)
      .set({
        lastSyncAt: nowMs,
        lastSyncStatus: 'ok',
        lastSyncError: null,
        updatedAt: nowMs,
      })
      .where(eq(subscriptions.id, subscriptionId));

    return {
      subscriptionId,
      status: 'ok',
      shortCircuited: true,
      nodeCount: sub.nodeCount,
      addedCount: 0,
      updatedCount: 0,
      removedLinkCount: 0,
      markedRemovedFromSourceCount: 0,
      restoredCount: 0,
      strippedSecretCount: 0,
      addedDomainTargets: [],
      warnings: [],
      error: null,
    };
  }

  const parsed = parseSubscriptionWorker(bodyText);
  if (parsed.unsupportedComplexYaml) {
    const safeError =
      'Subscription uses unsupported complex YAML anchors/tags in Worker streaming mode; please use browser import';
    logger.warn('subscription skipped unsupported complex yaml', { subscriptionId });
    return recordFailure('skipped_too_large', safeError, parsed.warnings);
  }

  // Load previously active subscription_nodes links for this subscription
  const prevActiveLinks = await db
    .select({ nodeId: subscriptionNodes.nodeId })
    .from(subscriptionNodes)
    .where(
      and(eq(subscriptionNodes.subscriptionId, subscriptionId), isNull(subscriptionNodes.removedAt)),
    )
    .all();
  const prevActiveNodeIds = prevActiveLinks.map((row) => row.nodeId);

  // Batch-lookup existing nodes by identity_key (chunked safely under D1's 100-var limit)
  const existingByIdentity = new Map<string, typeof nodes.$inferSelect>();
  const parsedIdentityKeys = parsed.nodes.map((ep) => ep.identityKey);
  for (const chunk of chunkArray(parsedIdentityKeys, D1_IN_CHUNK_SIZE)) {
    const rows = await db
      .select()
      .from(nodes)
      .where(inArray(nodes.identityKey, chunk))
      .all();
    for (const row of rows) {
      existingByIdentity.set(row.identityKey, row);
    }
  }

  let addedCount = 0;
  let updatedCount = 0;
  let restoredCount = 0;
  const addedDomainTargets: Array<{ id: string; host: string }> = [];

  // Partition into brand-new vs existing endpoints
  const missingEndpoints: ParsedEndpoint[] = [];
  const existingEndpoints: ParsedEndpoint[] = [];
  for (const ep of parsed.nodes) {
    if (existingByIdentity.has(ep.identityKey)) {
      existingEndpoints.push(ep);
    } else {
      missingEndpoints.push(ep);
    }
  }

  // Chunked multi-row INSERT ... ON CONFLICT DO NOTHING executed via db.batch()
  if (missingEndpoints.length > 0) {
    const insertStmts = chunkArray(missingEndpoints, D1_NODE_INSERT_CHUNK_SIZE).map((epChunk) =>
      db
        .insert(nodes)
        .values(
          epChunk.map((ep) => {
            const hint = inferIpProtocolHint({
              host: ep.host,
              name: ep.name,
              tags: ep.tags,
            });
            const isLiteral = hint.ipProtocolSource === 'literal';
            const isPublicLiteral = isLiteral && !isPrivateOrReservedIp(ep.host);
            return {
              id: crypto.randomUUID(),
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
              sourceType: 'subscription',
              sourceStatus: 'active',
              manualOverrideJson: null,
              enabled: 1,
              detectedIpProtocol: isLiteral ? hint.detectedIpProtocol : 'unknown',
              ipProtocolSource: isLiteral ? 'literal' : 'unknown',
              dnsResolvedIpv4Json:
                isPublicLiteral && hint.detectedIpProtocol === 'ipv4'
                  ? JSON.stringify([ep.host])
                  : '[]',
              dnsResolvedIpv6Json:
                isPublicLiteral && hint.detectedIpProtocol === 'ipv6'
                  ? JSON.stringify([ep.host])
                  : '[]',
              dnsCheckedAt: isLiteral ? nowMs : null,
              createdAt: nowMs,
              updatedAt: nowMs,
            };
          }),
        )
        .onConflictDoNothing({ target: nodes.identityKey })
        .returning(),
    );

    for (const stmtChunk of chunkArray(insertStmts, D1_BATCH_STMT_CHUNK_SIZE)) {
      const [first, ...rest] = stmtChunk;
      if (first) {
        const batchResults = await db.batch([first, ...rest]);
        for (const insertedRows of batchResults) {
          for (const row of insertedRows) {
            existingByIdentity.set(row.identityKey, row);
            addedCount += 1;
            const normHost = normalizeHost(row.host);
            if (normHost && !isValidIpv4(normHost) && !isValidIpv6(normHost)) {
              addedDomainTargets.push({ id: row.id, host: row.host });
            }
          }
        }
      }
    }

    // Handle any concurrent-insert races by re-querying unresolved identity keys
    const racedEndpoints = missingEndpoints.filter((ep) => !existingByIdentity.has(ep.identityKey));
    if (racedEndpoints.length > 0) {
      for (const chunk of chunkArray(
        racedEndpoints.map((ep) => ep.identityKey),
        D1_IN_CHUNK_SIZE,
      )) {
        const rows = await db
          .select()
          .from(nodes)
          .where(inArray(nodes.identityKey, chunk))
          .all();
        for (const row of rows) {
          existingByIdentity.set(row.identityKey, row);
        }
      }
      for (const ep of racedEndpoints) {
        if (!existingByIdentity.has(ep.identityKey)) {
          throw new Error('Failed to resolve node for identityKey after batched upsert');
        }
        existingEndpoints.push(ep);
      }
    }
  }

  // Diff existing nodes against effective (non-overridden) desired fields; skip no-op UPDATEs
  const dirtyUpdateStmts: Array<ReturnType<typeof buildNodeUpdateStmt>> = [];
  function buildNodeUpdateStmt(nodeId: string, patch: Partial<typeof nodes.$inferInsert>) {
    return db.update(nodes).set(patch).where(eq(nodes.id, nodeId));
  }

  for (const ep of existingEndpoints) {
    const existing = existingByIdentity.get(ep.identityKey);
    if (!existing) continue;

    const overridden = parseManualOverrides(existing.manualOverrideJson);
    const updatePatch: Partial<typeof nodes.$inferInsert> = {};

    if (existing.host !== ep.host) {
      updatePatch.host = ep.host;
    }
    if (existing.port !== ep.port) {
      updatePatch.port = ep.port;
    }
    if (existing.endpointKey !== ep.endpointKey) {
      updatePatch.endpointKey = ep.endpointKey;
    }
    if (existing.transportFamily !== ep.transportFamily) {
      updatePatch.transportFamily = ep.transportFamily;
    }
    if (existing.probeCapability !== ep.probeCapability) {
      updatePatch.probeCapability = ep.probeCapability;
    }
    if (!overridden.has('name') && existing.name !== ep.name) {
      updatePatch.name = ep.name;
    }
    if (!overridden.has('sni') && existing.sni !== ep.sni) {
      updatePatch.sni = ep.sni;
    }
    if (
      !overridden.has('protocolHint') &&
      ep.protocolHint !== null &&
      existing.protocolHint !== ep.protocolHint
    ) {
      updatePatch.protocolHint = ep.protocolHint;
    }
    if (!overridden.has('tags') && ep.tags !== undefined) {
      const nextTagsJson = JSON.stringify(ep.tags);
      if (existing.tagsJson !== nextTagsJson) {
        updatePatch.tagsJson = nextTagsJson;
      }
    }
    if (!overridden.has('groupName') && ep.groupName !== undefined && existing.groupName !== ep.groupName) {
      updatePatch.groupName = ep.groupName;
    }
    if (existing.sourceStatus === 'removed_from_source') {
      updatePatch.sourceStatus = 'active';
      restoredCount += 1;
    }

    // Preserve existing.sourceType (especially 'manual') and existing.enabled; skip no-op writes
    if (Object.keys(updatePatch).length > 0) {
      updatePatch.updatedAt = nowMs;
      dirtyUpdateStmts.push(buildNodeUpdateStmt(existing.id, updatePatch));
      updatedCount += 1;
    }
  }

  for (const stmtChunk of chunkArray(dirtyUpdateStmts, D1_BATCH_STMT_CHUNK_SIZE)) {
    const [first, ...rest] = stmtChunk;
    if (first) {
      await db.batch([first, ...rest]);
    }
  }

  const currentNodeIds: string[] = [];
  const currentNodeIdSet = new Set<string>();
  const linkRows: Array<typeof subscriptionNodes.$inferInsert> = [];

  for (const ep of parsed.nodes) {
    const resolved = existingByIdentity.get(ep.identityKey);
    if (!resolved) continue;
    if (!currentNodeIdSet.has(resolved.id)) {
      currentNodeIdSet.add(resolved.id);
      currentNodeIds.push(resolved.id);
      linkRows.push({
        subscriptionId,
        nodeId: resolved.id,
        sourceName: ep.name,
        lastSeenAt: nowMs,
        removedAt: null,
      });
    }
  }

  const linkUpsertStmts = chunkArray(linkRows, D1_LINK_UPSERT_CHUNK_SIZE).map((linkChunk) =>
    db
      .insert(subscriptionNodes)
      .values(linkChunk)
      .onConflictDoUpdate({
        target: [subscriptionNodes.subscriptionId, subscriptionNodes.nodeId],
        set: {
          sourceName: sql`excluded.source_name`,
          lastSeenAt: nowMs,
          removedAt: null,
        },
      }),
  );

  for (const stmtChunk of chunkArray(linkUpsertStmts, D1_BATCH_STMT_CHUNK_SIZE)) {
    const [first, ...rest] = stmtChunk;
    if (first) {
      await db.batch([first, ...rest]);
    }
  }

  // Soft-remove links that were active in this subscription but absent from the latest parse
  const removedNodeIds = prevActiveNodeIds.filter((id) => !currentNodeIdSet.has(id));
  let markedRemovedFromSourceCount = 0;

  if (removedNodeIds.length > 0) {
    for (const chunk of chunkArray(removedNodeIds, D1_IN_CHUNK_SIZE)) {
      await db
        .update(subscriptionNodes)
        .set({ removedAt: nowMs })
        .where(
          and(
            eq(subscriptionNodes.subscriptionId, subscriptionId),
            isNull(subscriptionNodes.removedAt),
            inArray(subscriptionNodes.nodeId, chunk),
          ),
        );
    }

    // Check which removed nodes still have at least one active link in another subscription
    const stillActiveElsewhere = new Set<string>();
    for (const chunk of chunkArray(removedNodeIds, D1_IN_CHUNK_SIZE)) {
      const remainingLinks = await db
        .select({ nodeId: subscriptionNodes.nodeId })
        .from(subscriptionNodes)
        .where(and(isNull(subscriptionNodes.removedAt), inArray(subscriptionNodes.nodeId, chunk)))
        .all();
      for (const link of remainingLinks) {
        stillActiveElsewhere.add(link.nodeId);
      }
    }

    const orphanedNodeIds = removedNodeIds.filter((id) => !stillActiveElsewhere.has(id));
    if (orphanedNodeIds.length > 0) {
      for (const chunk of chunkArray(orphanedNodeIds, D1_IN_CHUNK_SIZE)) {
        const flipped = await db
          .update(nodes)
          .set({
            sourceStatus: 'removed_from_source',
            updatedAt: nowMs,
          })
          .where(
            and(
              inArray(nodes.id, chunk),
              ne(nodes.sourceType, 'manual'),
              ne(nodes.sourceStatus, 'removed_from_source'),
            ),
          )
          .returning({ id: nodes.id })
          .all();
        markedRemovedFromSourceCount += flipped.length;
      }
    }
  }

  await db
    .update(subscriptions)
    .set({
      nodeCount: currentNodeIds.length,
      lastContentHash: contentHash,
      lastSyncAt: nowMs,
      lastSyncStatus: 'ok',
      lastSyncError: null,
      updatedAt: nowMs,
    })
    .where(eq(subscriptions.id, subscriptionId));

  return {
    subscriptionId,
    status: 'ok',
    shortCircuited: false,
    nodeCount: currentNodeIds.length,
    addedCount,
    updatedCount,
    removedLinkCount: removedNodeIds.length,
    markedRemovedFromSourceCount,
    restoredCount,
    strippedSecretCount: parsed.strippedSecretCount,
    addedDomainTargets,
    warnings: parsed.warnings,
    error: null,
  };
}
