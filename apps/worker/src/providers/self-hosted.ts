import { ObservationErrorClassSchema, ProbeGroupSchema } from '@nodecheck/shared';
import { createLogger, type Logger, REDACTED, redactSensitive } from '../security/redact';
import { assertSafePublicUrl, safeFetchWithRedirects, SsrfBlockedError } from '../security/ssrf';
import {
  type AdapterContext,
  type CheckType,
  type NormalizedObservation,
  type ObservationErrorClass,
  type PollCheckResult,
  type ProbeCatalogItem,
  type ProbeGroup,
  type ProbeProviderAdapter,
  type ProviderCapabilities,
  ProviderError,
  type ProviderQuotaSnapshot,
  type SubmitCheckRequest,
  type SubmitCheckResult,
} from './types';

export const MAX_TARGETS_PER_AGENT = 10;
export const MAX_SELF_HOSTED_CONCURRENCY = 4;
export const MAX_TARGET_TIMEOUT_MS = 5_000;
export const MIN_TARGET_TIMEOUT_MS = 100;
export const DEFAULT_TARGET_TIMEOUT_MS = 5_000;
export const MAX_AGENT_RESPONSE_BYTES = 512 * 1024;

const MAX_ERROR_DETAIL_LEN = 500;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const textEncoder = new TextEncoder();
const defaultLogger = createLogger('providers.self_hosted');

export interface SelfHostedAgentAvailabilityRow {
  id: string;
  probeGroup: string;
  supportsIpv6: boolean | number;
  supportsIcmp?: boolean | number;
  supportsCustomSniTls?: boolean | number;
  enabled?: boolean | number;
  online: boolean | number;
}

/**
 * Returns the set of probe groups that have at least one enabled, online self-hosted agent
 * capable of IPv6 (and optionally the requested `checkType`).
 */
export function getSelfHostedIpv6AvailableGroups(
  agents: ReadonlyArray<SelfHostedAgentAvailabilityRow>,
  checkType?: CheckType,
): Set<ProbeGroup> {
  const groups = new Set<ProbeGroup>();
  for (const agent of agents) {
    const isEnabled =
      agent.enabled === undefined ? true : agent.enabled === true || agent.enabled === 1;
    const isOnline = agent.online === true || agent.online === 1;
    const hasIpv6 = agent.supportsIpv6 === true || agent.supportsIpv6 === 1;
    if (!isEnabled || !isOnline || !hasIpv6) {
      continue;
    }
    if (checkType === 'icmp_ping' && (agent.supportsIcmp === false || agent.supportsIcmp === 0)) {
      continue;
    }
    if (
      checkType === 'tls_sni' &&
      (agent.supportsCustomSniTls === false || agent.supportsCustomSniTls === 0)
    ) {
      continue;
    }
    const parsedGroup = ProbeGroupSchema.safeParse(agent.probeGroup);
    if (parsedGroup.success) {
      groups.add(parsedGroup.data);
    }
  }
  return groups;
}

export function hasSelfHostedIpv6AgentForGroup(
  agents: ReadonlyArray<SelfHostedAgentAvailabilityRow>,
  group: ProbeGroup,
  checkType?: CheckType,
): boolean {
  return getSelfHostedIpv6AvailableGroups(agents, checkType).has(group);
}

export interface SelfHostedAgentConfig {
  id: string;
  name?: string;
  baseUrl: string;
  secret: string;
  probeGroup: ProbeGroup;
  country?: string | null;
  region?: string | null;
  isp?: string | null;
  supportsIpv6?: boolean;
  supportsIcmp?: boolean;
  supportsCustomSniTls?: boolean;
  enabled?: boolean;
  online?: boolean;
}

export interface SelfHostedFleetAdapterOptions {
  agents: ReadonlyArray<SelfHostedAgentConfig>;
  fetchImpl?: typeof fetch;
  logger?: Logger;
  nowMs?: () => number;
  maxConcurrency?: number;
}

interface PublicAgentRecord {
  readonly id: string;
  readonly name: string;
  readonly baseUrl: string;
  readonly probeGroup: ProbeGroup;
  readonly country: string | null;
  readonly region: string | null;
  readonly isp: string | null;
  readonly supportsIpv6: boolean;
  readonly supportsIcmp: boolean;
  readonly supportsCustomSniTls: boolean;
  readonly enabled: boolean;
  readonly online: boolean;
}

interface BatchTargetItem {
  readonly reqIndex: number;
  readonly targetId: string;
  readonly req: SubmitCheckRequest;
}

interface RawAgentObservation {
  targetId?: unknown;
  idempotencyKey?: unknown;
  probeCode?: unknown;
  probeGroup?: unknown;
  probeLabel?: unknown;
  ipVersion?: unknown;
  resolvedIp?: unknown;
  connectedIpKnown?: unknown;
  success?: unknown;
  lossPct?: unknown;
  rttMinMs?: unknown;
  rttAvgMs?: unknown;
  rttMaxMs?: unknown;
  tlsCertSubject?: unknown;
  errorClass?: unknown;
  errorDetail?: unknown;
  observedAt?: unknown;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, '0');
  }
  return out;
}

function randomNonceHex(byteLen = 16): string {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export async function computeHmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, textEncoder.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

export async function signSelfHostedRequest(
  secret: string,
  body: string,
  opts?: { nowMs?: number; nonce?: string },
): Promise<{
  timestamp: string;
  nonce: string;
  signature: string;
  headers: Record<string, string>;
}> {
  const nowMs = opts?.nowMs ?? Date.now();
  const timestamp = String(Math.floor(nowMs / 1000));
  const nonce = opts?.nonce ?? randomNonceHex(16);
  const signature = await computeHmacSha256Hex(secret, `${timestamp}.${nonce}.${body}`);
  return {
    timestamp,
    nonce,
    signature,
    headers: {
      'X-NC-Timestamp': timestamp,
      'X-NC-Nonce': nonce,
      'X-NC-Signature': signature,
    },
  };
}

function clampTargetTimeoutMs(rawMs: number | undefined): number {
  if (typeof rawMs !== 'number' || !Number.isFinite(rawMs) || rawMs <= 0) {
    return DEFAULT_TARGET_TIMEOUT_MS;
  }
  return Math.max(MIN_TARGET_TIMEOUT_MS, Math.min(MAX_TARGET_TIMEOUT_MS, Math.round(rawMs)));
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function detectIpVersion(ip: string | null | undefined): 4 | 6 | null {
  if (!ip) {
    return null;
  }
  const trimmed = ip.trim();
  if (trimmed.includes(':')) {
    return 6;
  }
  if (IPV4_RE.test(trimmed)) {
    return 4;
  }
  return null;
}

function asNonNegativeFinite(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) {
    return value;
  }
  return null;
}

function asLossPct(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 100) {
    return value;
  }
  return null;
}

function asOptionalString(value: unknown): string | null {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  return null;
}

function parseRetryAfterSec(headers: Headers, nowMs: number): number | undefined {
  const raw = headers.get('retry-after')?.trim();
  if (!raw) {
    return undefined;
  }
  if (/^\d+$/.test(raw)) {
    const secs = Number.parseInt(raw, 10);
    return Number.isSafeInteger(secs) && secs >= 0 ? secs : undefined;
  }
  const parsedDate = Date.parse(raw);
  if (Number.isFinite(parsedDate)) {
    return Math.max(0, Math.ceil((parsedDate - nowMs) / 1000));
  }
  return undefined;
}

function stripLiteralSecrets(
  value: unknown,
  secrets: ReadonlyArray<string>,
  depth = 0,
): unknown {
  if (depth >= 12 || value === null || value === undefined || secrets.length === 0) {
    return value;
  }
  if (typeof value === 'string') {
    let out = value;
    for (const secret of secrets) {
      if (secret.length > 0 && out.includes(secret)) {
        out = out.replaceAll(secret, REDACTED);
      }
    }
    return out;
  }
  if (Array.isArray(value)) {
    return value.map((item) => stripLiteralSecrets(item, secrets, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = stripLiteralSecrets(v, secrets, depth + 1);
    }
    return out;
  }
  return value;
}

function isAbortOrTimeoutError(err: unknown): boolean {
  if (err instanceof Error) {
    if (err.name === 'AbortError' || err.name === 'TimeoutError') {
      return true;
    }
    if (/\b(?:timed?\s*out|timeout|aborted|deadline\s*exceeded)\b/i.test(err.message)) {
      return true;
    }
  }
  return false;
}

function chunkArray<T>(items: readonly T[], size: number): T[][] {
  const step = Math.max(1, Math.floor(size));
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += step) {
    out.push(items.slice(i, i + step));
  }
  return out;
}

async function runWithConcurrency<T>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<void>,
): Promise<void> {
  if (items.length === 0) {
    return;
  }
  const limit = Math.max(1, Math.min(MAX_SELF_HOSTED_CONCURRENCY, Math.floor(concurrency), items.length));
  let nextIndex = 0;

  async function runWorker(): Promise<void> {
    while (true) {
      const idx = nextIndex;
      nextIndex += 1;
      if (idx >= items.length) {
        return;
      }
      await worker(items[idx]!, idx);
    }
  }

  const workers: Promise<void>[] = [];
  for (let i = 0; i < limit; i += 1) {
    workers.push(runWorker());
  }
  await Promise.all(workers);
}

export class SelfHostedFleetAdapter implements ProbeProviderAdapter {
  readonly type = 'self_hosted' as const;

  readonly #agents: ReadonlyArray<PublicAgentRecord>;
  readonly #agentsById: ReadonlyMap<string, PublicAgentRecord>;
  readonly #secretsByAgentId: ReadonlyMap<string, string>;
  readonly #uniqueSecretsDesc: ReadonlyArray<string>;
  readonly #fetchImpl: typeof fetch;
  readonly #logger: Logger;
  readonly #nowMsFn: () => number;
  readonly #maxConcurrency: number;

  constructor(options: SelfHostedFleetAdapterOptions) {
    const publicAgents: PublicAgentRecord[] = [];
    const agentsById = new Map<string, PublicAgentRecord>();
    const secretsByAgentId = new Map<string, string>();
    const secretSet = new Set<string>();

    for (const raw of options.agents) {
      const id = raw.id.trim();
      if (!id || agentsById.has(id)) {
        continue;
      }
      const probeGroup = ProbeGroupSchema.safeParse(raw.probeGroup).success
        ? raw.probeGroup
        : 'other';
      const normalizedBaseUrl = raw.baseUrl.trim().replace(/\/+$/, '');
      const record: PublicAgentRecord = {
        id,
        name: raw.name?.trim() || id,
        baseUrl: normalizedBaseUrl,
        probeGroup,
        country: raw.country ?? null,
        region: raw.region ?? null,
        isp: raw.isp ?? null,
        supportsIpv6: raw.supportsIpv6 === true,
        supportsIcmp: raw.supportsIcmp !== false,
        supportsCustomSniTls: raw.supportsCustomSniTls !== false,
        enabled: raw.enabled !== false,
        online: raw.online !== false,
      };
      publicAgents.push(record);
      agentsById.set(id, record);
      const secret = typeof raw.secret === 'string' ? raw.secret : '';
      secretsByAgentId.set(id, secret);
      if (secret.length > 0) {
        secretSet.add(secret);
      }
    }

    this.#agents = publicAgents;
    this.#agentsById = agentsById;
    this.#secretsByAgentId = secretsByAgentId;
    this.#uniqueSecretsDesc = [...secretSet].sort((a, b) => b.length - a.length);
    this.#fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.#logger = options.logger ?? defaultLogger;
    this.#nowMsFn = options.nowMs ?? (() => Date.now());
    const rawConcurrency = options.maxConcurrency;
    const requestedConcurrency =
      typeof rawConcurrency === 'number' && Number.isFinite(rawConcurrency)
        ? rawConcurrency
        : MAX_SELF_HOSTED_CONCURRENCY;
    this.#maxConcurrency = Math.max(
      1,
      Math.min(MAX_SELF_HOSTED_CONCURRENCY, Math.floor(requestedConcurrency)),
    );
  }

  getCapabilities(): ProviderCapabilities {
    const activeAgents = this.#agents.filter((a) => a.enabled && a.online);
    return {
      supportsTcpPing: true,
      supportsIcmpPing:
        activeAgents.length === 0 ? true : activeAgents.some((a) => a.supportsIcmp),
      supportsDns: true,
      supportsCustomSniTls:
        activeAgents.length === 0 ? true : activeAgents.some((a) => a.supportsCustomSniTls),
      supportsIpv6: activeAgents.length === 0 ? true : activeAgents.some((a) => a.supportsIpv6),
      returnsConnectedIp: true,
      supportsIdempotencyKey: true,
      billingModel: 'self_hosted_zero',
      resultTtlSec: null,
      recommendedMinPollSec: 0,
    };
  }

  async listProbes(_ctx: AdapterContext): Promise<ProbeCatalogItem[]> {
    return this.#agents
      .filter((agent) => agent.enabled)
      .map((agent) => ({
        probeCode: agent.id,
        displayName: agent.name,
        country: agent.country,
        region: agent.region,
        city: null,
        isp: agent.isp,
        asn: null,
        probeGroup: agent.probeGroup,
        supportsIpv6: agent.supportsIpv6,
        online: agent.online,
      }));
  }

  async getQuota(ctx: AdapterContext): Promise<ProviderQuotaSnapshot> {
    const enabledAgents = this.#agents.filter((a) => a.enabled);
    const onlineAgents = enabledAgents.filter((a) => a.online);
    return {
      billingModel: 'self_hosted_zero',
      remainingCredits: null,
      totalCredits: null,
      rateLimitLimit: null,
      rateLimitRemaining: null,
      rateLimitResetSec: null,
      authenticated: true,
      raw: {
        agentCount: this.#agents.length,
        enabledAgents: enabledAgents.length,
        onlineAgents: onlineAgents.length,
      },
      syncedAt: this.#resolveNowMs(ctx),
    };
  }

  async submitCheck(ctx: AdapterContext, req: SubmitCheckRequest): Promise<SubmitCheckResult> {
    const results = await this.submitBatch(ctx, [req]);
    return results[0] ?? { mode: 'sync', immediateObservations: [], estimatedCredits: 0 };
  }

  /**
   * Batches multiple check requests across selected self-hosted agents, chunking up to
   * `MAX_TARGETS_PER_AGENT` (10) targets per signed `POST /v1/probe` HTTP request to stay
   * within the Cloudflare Workers Free 50-subrequest budget.
   */
  async submitBatch(
    ctx: AdapterContext,
    requests: ReadonlyArray<SubmitCheckRequest>,
  ): Promise<SubmitCheckResult[]> {
    if (requests.length === 0) {
      return [];
    }

    const nowMs = this.#resolveNowMs(ctx);
    const observationsByRequest: NormalizedObservation[][] = requests.map(() => []);
    const errorsByRequest: Array<Array<{ agent: PublicAgentRecord; error: ProviderError }>> =
      requests.map(() => []);
    const targetsByAgentId = new Map<string, BatchTargetItem[]>();

    for (let reqIndex = 0; reqIndex < requests.length; reqIndex += 1) {
      const req = requests[reqIndex]!;
      const selectedAgents = this.#selectAgents(req);
      const targetId = `${reqIndex}:${req.idempotencyKey}`;

      for (const agent of selectedAgents) {
        const list = targetsByAgentId.get(agent.id) ?? [];
        list.push({ reqIndex, targetId, req });
        targetsByAgentId.set(agent.id, list);
      }
    }

    interface DispatchJob {
      agent: PublicAgentRecord;
      targets: BatchTargetItem[];
      chunkIndex: number;
    }

    const jobs: DispatchJob[] = [];
    for (const [agentId, items] of targetsByAgentId.entries()) {
      const agent = this.#agentsById.get(agentId);
      if (!agent) {
        continue;
      }
      const chunks = chunkArray(items, MAX_TARGETS_PER_AGENT);
      for (let chunkIndex = 0; chunkIndex < chunks.length; chunkIndex += 1) {
        jobs.push({ agent, targets: chunks[chunkIndex]!, chunkIndex });
      }
    }

    await runWithConcurrency(jobs, this.#maxConcurrency, async (job) => {
      try {
        const matched = await this.#dispatchAgentChunk(ctx, job.agent, job.targets, nowMs);
        for (const item of job.targets) {
          const itemObs = matched.get(item.targetId);
          if (itemObs && itemObs.length > 0) {
            observationsByRequest[item.reqIndex]!.push(...itemObs);
          } else {
            observationsByRequest[item.reqIndex]!.push({
              probeCode: job.agent.id,
              probeGroup: job.agent.probeGroup,
              probeLabel: job.agent.name,
              connectedIpKnown: false,
              success: false,
              errorClass: 'probe_error',
              errorDetail: 'Self-hosted agent omitted observation for target',
              observedAt: nowMs,
            });
          }
        }
      } catch (err) {
        const providerErr = this.#normalizeError(err, job.agent);
        for (const item of job.targets) {
          errorsByRequest[item.reqIndex]!.push({ agent: job.agent, error: providerErr });
        }
      }
    });

    const results: SubmitCheckResult[] = new Array(requests.length);
    for (let i = 0; i < requests.length; i += 1) {
      const obsList = observationsByRequest[i]!;
      const failures = errorsByRequest[i]!;

      if (obsList.length === 0 && failures.length > 0) {
        throw failures[0]!.error;
      }

      if (failures.length > 0) {
        for (const failure of failures) {
          obsList.push({
            probeCode: failure.agent.id,
            probeGroup: failure.agent.probeGroup,
            probeLabel: failure.agent.name,
            connectedIpKnown: false,
            success: false,
            errorClass:
              failure.error.code === 'SUBMIT_TIMEOUT_UNCERTAIN' ? 'timeout' : 'probe_error',
            errorDetail: this.#sanitizeDetail(failure.error.message),
            observedAt: nowMs,
          });
        }
      }

      results[i] = {
        mode: 'sync',
        immediateObservations: obsList,
        estimatedCredits: 0,
      };
    }

    return results;
  }

  async pollResult(_ctx: AdapterContext, _externalTaskId: string): Promise<PollCheckResult> {
    return {
      status: 'completed',
      observations: [],
    };
  }

  #resolveNowMs(ctx?: AdapterContext): number {
    if (typeof ctx?.nowMs === 'number' && Number.isFinite(ctx.nowMs)) {
      return ctx.nowMs;
    }
    return this.#nowMsFn();
  }

  #resolveEffectiveIpVersion(req: SubmitCheckRequest): 4 | 6 | 'auto' {
    const explicit =
      req.ipVersion === 4 || req.ipVersion === 6
        ? req.ipVersion
        : req.probeSelection?.ipVersion;
    if (explicit === 4 || explicit === 6) {
      return explicit;
    }
    return 'auto';
  }

  #selectAgents(req: SubmitCheckRequest): PublicAgentRecord[] {
    const effectiveIpVersion = this.#resolveEffectiveIpVersion(req);
    const eligible = this.#agents.filter((agent) => {
      if (!agent.enabled || !agent.online) {
        return false;
      }
      if (req.checkType === 'tls_sni' && !agent.supportsCustomSniTls) {
        return false;
      }
      if (req.checkType === 'icmp_ping' && !agent.supportsIcmp) {
        return false;
      }
      if (effectiveIpVersion === 6 && !agent.supportsIpv6) {
        return false;
      }
      return true;
    });

    const selection = req.probeSelection ?? {};
    const selected: PublicAgentRecord[] = [];
    const seenIds = new Set<string>();

    const pushUnique = (agent: PublicAgentRecord) => {
      if (!seenIds.has(agent.id)) {
        seenIds.add(agent.id);
        selected.push(agent);
      }
    };

    const probeCodes = (selection.probeCodes ?? [])
      .map((c) => c.trim())
      .filter((c) => c.length > 0);

    if (probeCodes.length > 0) {
      const eligibleById = new Map(eligible.map((a) => [a.id, a]));
      for (const code of probeCodes) {
        const match = eligibleById.get(code);
        if (match) {
          pushUnique(match);
        }
      }
    } else if (selection.groups && selection.groups.length > 0) {
      const uniqueGroups = [...new Set(selection.groups)];
      const limitPerGroup =
        typeof selection.limitPerGroup === 'number' && selection.limitPerGroup > 0
          ? Math.floor(selection.limitPerGroup)
          : undefined;

      for (const group of uniqueGroups) {
        const groupAgents = eligible.filter((a) => a.probeGroup === group);
        const bounded =
          limitPerGroup !== undefined ? groupAgents.slice(0, limitPerGroup) : groupAgents;
        for (const agent of bounded) {
          pushUnique(agent);
        }
      }
    } else {
      const limitPerGroup =
        typeof selection.limitPerGroup === 'number' && selection.limitPerGroup > 0
          ? Math.floor(selection.limitPerGroup)
          : undefined;

      if (limitPerGroup !== undefined) {
        const countByGroup = new Map<ProbeGroup, number>();
        for (const agent of eligible) {
          const count = countByGroup.get(agent.probeGroup) ?? 0;
          if (count < limitPerGroup) {
            countByGroup.set(agent.probeGroup, count + 1);
            pushUnique(agent);
          }
        }
      } else {
        for (const agent of eligible) {
          pushUnique(agent);
        }
      }
    }

    if (selected.length === 0) {
      throw new ProviderError(
        'PROBE_UNAVAILABLE',
        effectiveIpVersion === 6
          ? 'No online IPv6-capable self-hosted agents match the requested probe selection'
          : 'No online self-hosted agents match the requested probe selection',
        { providerType: 'self_hosted' },
      );
    }

    return selected;
  }

  async #dispatchAgentChunk(
    ctx: AdapterContext,
    agent: PublicAgentRecord,
    targets: ReadonlyArray<BatchTargetItem>,
    observedNowMs: number,
  ): Promise<Map<string, NormalizedObservation[]>> {
    let parsedBaseUrl: URL;
    try {
      parsedBaseUrl = assertSafePublicUrl(agent.baseUrl);
    } catch (err) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        this.#scrubString(
          `Blocked unsafe self-hosted agent URL for ${agent.id}: ${err instanceof Error ? err.message : String(err)}`,
        ),
        { providerType: 'self_hosted', cause: this.#sanitizeCause(err) },
      );
    }

    if (parsedBaseUrl.username || parsedBaseUrl.password) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `Self-hosted agent ${agent.id} baseUrl must not contain embedded credentials`,
        { providerType: 'self_hosted' },
      );
    }

    if (parsedBaseUrl.search || parsedBaseUrl.hash) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `Self-hosted agent ${agent.id} baseUrl must not contain query string or fragment`,
        { providerType: 'self_hosted' },
      );
    }

    const probeUrl = `${agent.baseUrl}/v1/probe`;
    let validatedUrl: URL;
    try {
      validatedUrl = assertSafePublicUrl(probeUrl);
    } catch (err) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        this.#scrubString(
          `Blocked unsafe self-hosted agent URL for ${agent.id}: ${err instanceof Error ? err.message : String(err)}`,
        ),
        { providerType: 'self_hosted', cause: this.#sanitizeCause(err) },
      );
    }

    const secret = this.#secretsByAgentId.get(agent.id) ?? '';
    if (!secret) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `Missing HMAC signing secret for self-hosted agent ${agent.id}`,
        { providerType: 'self_hosted' },
      );
    }

    const payload = {
      targets: targets.map((item) => ({
        id: item.targetId,
        idempotencyKey: item.req.idempotencyKey,
        checkType: item.req.checkType,
        targetHost: item.req.targetHost,
        ...(item.req.targetPort !== undefined ? { targetPort: item.req.targetPort } : {}),
        ...(item.req.targetSni !== undefined ? { targetSni: item.req.targetSni } : {}),
        ipVersion: this.#resolveEffectiveIpVersion(item.req),
        timeoutMs: clampTargetTimeoutMs(item.req.timeoutMs),
      })),
    };

    const bodyText = JSON.stringify(payload);
    // Always sign X-NC-Timestamp with a fresh clock reading right before dispatch so hoisted
    // chunk ctx.nowMs timestamps never trip the agent's ±60s replay window on slow batches/retries.
    const signed = await signSelfHostedRequest(secret, bodyText, { nowMs: this.#nowMsFn() });

    const maxTargetTimeoutMs = Math.max(
      ...targets.map((item) => clampTargetTimeoutMs(item.req.timeoutMs)),
    );
    const httpTimeoutMs = Math.min(15_000, Math.max(maxTargetTimeoutMs + 2_000, 1_000));
    const idempotencyHeader =
      targets.length === 1
        ? targets[0]!.req.idempotencyKey
        : `${targets[0]!.req.idempotencyKey}:batch:${targets.length}`;

    let response: Response;
    let responseBodyText: string;
    try {
      const fetched = await safeFetchWithRedirects(validatedUrl.toString(), {
        maxBytes: MAX_AGENT_RESPONSE_BYTES,
        timeoutMs: httpTimeoutMs,
        maxRedirects: 0,
        fetchImpl: this.#fetchImpl,
        init: {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            'X-Idempotency-Key': idempotencyHeader,
            ...signed.headers,
          },
          body: bodyText,
          signal: ctx.signal,
        },
      });
      response = fetched.response;
      responseBodyText = fetched.bodyText;
    } catch (err) {
      const scrubbedMsg = this.#scrubString(err instanceof Error ? err.message : String(err));
      const logger = ctx.logger ?? this.#logger;
      logger.warn('Self-hosted agent request failed', {
        agentId: agent.id,
        error: scrubbedMsg,
      });

      if (err instanceof SsrfBlockedError || /Exceeded maxRedirects/i.test(scrubbedMsg)) {
        throw new ProviderError(
          'PROVIDER_OUTAGE',
          `Self-hosted agent ${agent.id} request blocked: ${scrubbedMsg}`,
          { providerType: 'self_hosted', cause: this.#sanitizeCause(err) },
        );
      }

      if (isAbortOrTimeoutError(err)) {
        throw new ProviderError(
          'SUBMIT_TIMEOUT_UNCERTAIN',
          `Self-hosted agent ${agent.id} timed out: ${scrubbedMsg}`,
          { providerType: 'self_hosted', cause: this.#sanitizeCause(err) },
        );
      }

      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `Self-hosted agent ${agent.id} transport error: ${scrubbedMsg}`,
        { providerType: 'self_hosted', cause: this.#sanitizeCause(err) },
      );
    }

    if (!response.ok) {
      const detail = this.#sanitizeDetail(responseBodyText) ?? `HTTP ${response.status}`;
      if (response.status === 429) {
        throw new ProviderError(
          'PROVIDER_RATE_LIMITED',
          `Self-hosted agent ${agent.id} rate limited: ${detail}`,
          {
            providerType: 'self_hosted',
            httpStatus: 429,
            retryAfterSec: parseRetryAfterSec(response.headers, this.#nowMsFn()),
          },
        );
      }
      if (response.status === 400) {
        throw new ProviderError(
          'TARGET_UNREACHABLE',
          `Self-hosted agent ${agent.id} rejected probe request: ${detail}`,
          { providerType: 'self_hosted', httpStatus: 400 },
        );
      }
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `Self-hosted agent ${agent.id} returned HTTP ${response.status}: ${detail}`,
        { providerType: 'self_hosted', httpStatus: response.status },
      );
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(responseBodyText);
    } catch (err) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `Self-hosted agent ${agent.id} returned malformed JSON`,
        { providerType: 'self_hosted', cause: this.#sanitizeCause(err) },
      );
    }

    if (!isPlainObject(parsed) || !Array.isArray(parsed.observations)) {
      throw new ProviderError(
        'PROVIDER_OUTAGE',
        `Self-hosted agent ${agent.id} response missing observations array`,
        { providerType: 'self_hosted' },
      );
    }

    const rawObservations = parsed.observations as RawAgentObservation[];
    const matched = new Map<string, NormalizedObservation[]>();
    const targetById = new Map(targets.map((t) => [t.targetId, t]));
    const targetsByIdempotency = new Map<string, BatchTargetItem[]>();
    for (const item of targets) {
      const list = targetsByIdempotency.get(item.req.idempotencyKey) ?? [];
      list.push(item);
      targetsByIdempotency.set(item.req.idempotencyKey, list);
    }

    for (let idx = 0; idx < rawObservations.length; idx += 1) {
      const rawObs = rawObservations[idx];
      if (!isPlainObject(rawObs)) {
        continue;
      }

      let matchedTarget: BatchTargetItem | undefined;
      const respTargetId = asOptionalString(rawObs.targetId);
      const respIdemKey = asOptionalString(rawObs.idempotencyKey);
      if (respTargetId) {
        matchedTarget = targetById.get(respTargetId);
        if (!matchedTarget) {
          this.#logger.warn('self_hosted_unrecognized_target_id', {
            agentId: agent.id,
            targetId: respTargetId,
          });
          continue;
        }
      } else if (respIdemKey) {
        const candidates = targetsByIdempotency.get(respIdemKey);
        if (candidates && candidates.length === 1) {
          matchedTarget = candidates[0];
        } else {
          continue;
        }
      } else {
        if (targets.length === 1) {
          matchedTarget = targets[0];
        } else if (rawObservations.length === targets.length) {
          matchedTarget = targets[idx];
        }
      }

      if (!matchedTarget) {
        continue;
      }

      const normalized = this.#normalizeObservation(rawObs, agent, observedNowMs);
      const list = matched.get(matchedTarget.targetId) ?? [];
      list.push(normalized);
      matched.set(matchedTarget.targetId, list);
    }

    return matched;
  }

  #normalizeObservation(
    raw: RawAgentObservation,
    agent: PublicAgentRecord,
    fallbackNowMs: number,
  ): NormalizedObservation {
    // Always stamp authoritative D1 agent metadata rather than trusting agent-reported fields,
    // preventing default env vars (hostname / "other") or compromised agents from spoofing identity.
    const probeCode = agent.id;
    const probeGroup: ProbeGroup = agent.probeGroup;
    const probeLabel = agent.name;
    const resolvedIp = asOptionalString(raw.resolvedIp);
    const ipVersion: 4 | 6 | null =
      raw.ipVersion === 4 || raw.ipVersion === 6 ? raw.ipVersion : detectIpVersion(resolvedIp);
    const connectedIpKnown =
      typeof raw.connectedIpKnown === 'boolean' ? raw.connectedIpKnown : true;
    const success = raw.success === true;

    const rttMinMs = asNonNegativeFinite(raw.rttMinMs);
    const rttAvgMs = asNonNegativeFinite(raw.rttAvgMs);
    const rttMaxMs = asNonNegativeFinite(raw.rttMaxMs);
    const lossPct = asLossPct(raw.lossPct);

    const rawErrClass = asOptionalString(raw.errorClass);
    const parsedErrClass =
      rawErrClass && ObservationErrorClassSchema.safeParse(rawErrClass).success
        ? (rawErrClass as ObservationErrorClass)
        : null;
    const errorClass: ObservationErrorClass = success
      ? (parsedErrClass ?? 'none')
      : parsedErrClass && parsedErrClass !== 'none'
        ? parsedErrClass
        : 'target_unreachable';

    const tlsCertSubjectRaw = asOptionalString(raw.tlsCertSubject);
    const tlsCertSubject = tlsCertSubjectRaw ? this.#scrubString(tlsCertSubjectRaw) : null;
    const errorDetail = this.#sanitizeDetail(asOptionalString(raw.errorDetail));
    const observedAt =
      typeof raw.observedAt === 'number' && Number.isSafeInteger(raw.observedAt) && raw.observedAt >= 0
        ? raw.observedAt
        : fallbackNowMs;

    return {
      probeCode,
      probeGroup,
      probeLabel,
      ipVersion,
      resolvedIp,
      connectedIpKnown,
      success,
      lossPct,
      rttMinMs,
      rttAvgMs,
      rttMaxMs,
      tlsCertSubject,
      errorClass,
      errorDetail,
      observedAt,
    };
  }

  #normalizeError(err: unknown, agent: PublicAgentRecord): ProviderError {
    if (err instanceof ProviderError) {
      return new ProviderError(err.code, this.#scrubString(err.message), {
        providerType: 'self_hosted',
        httpStatus: err.httpStatus,
        retryAfterSec: err.retryAfterSec,
        cause: this.#sanitizeCause(err.cause),
      });
    }
    const safeMsg = this.#scrubString(err instanceof Error ? err.message : String(err));
    return new ProviderError(
      isAbortOrTimeoutError(err) ? 'SUBMIT_TIMEOUT_UNCERTAIN' : 'PROVIDER_OUTAGE',
      `Self-hosted agent ${agent.id} failed: ${safeMsg}`,
      { providerType: 'self_hosted', cause: this.#sanitizeCause(err) },
    );
  }

  #scrubString(input: string): string {
    let out = String(redactSensitive(input));
    for (const secret of this.#uniqueSecretsDesc) {
      if (secret.length > 0 && out.includes(secret)) {
        out = out.replaceAll(secret, REDACTED);
      }
    }
    return out;
  }

  #sanitizeCause(err: unknown): unknown {
    if (err === undefined) {
      return undefined;
    }
    const safe = redactSensitive(err);
    return stripLiteralSecrets(safe, this.#uniqueSecretsDesc);
  }

  #sanitizeDetail(raw: string | null | undefined): string | null {
    if (!raw) {
      return null;
    }
    const cleaned = this.#scrubString(raw).trim();
    if (!cleaned) {
      return null;
    }
    return cleaned.length > MAX_ERROR_DETAIL_LEN
      ? `${cleaned.slice(0, MAX_ERROR_DETAIL_LEN)}...`
      : cleaned;
  }
}
