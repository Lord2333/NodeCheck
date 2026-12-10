import type {
  CfPlan,
  CheckStrategy,
  CheckType,
  CostEstimateInput,
  CostEstimateOutput,
  DashboardNodeLatencyItem,
  DualStackPolicy,
  GfwBlockScope,
  IpProtocol,
  IpProtocolSource,
  IpVersionOverride,
  IspCellState,
  IspLatencyCell,
  NodeStatus,
  PollingConfig,
  ProbeCapability,
  ProbeGroup,
  ProviderType,
  StagesConfig,
  SystemUpdateCheckData,
  Thresholds,
  TransportFamily,
} from '@nodecheck/shared';

export type { DashboardNodeLatencyItem, IspCellState, IspLatencyCell, SystemUpdateCheckData };

export interface ApiEnvelopeSuccess<T> {
  ok: true;
  data: T;
}

export interface ApiEnvelopeError {
  ok: false;
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
}

export type ApiEnvelope<T> = ApiEnvelopeSuccess<T> | ApiEnvelopeError;

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

type UnauthorizedListener = () => void;
const unauthorizedListeners = new Set<UnauthorizedListener>();

export function subscribeUnauthorized(listener: UnauthorizedListener): () => void {
  unauthorizedListeners.add(listener);
  return () => {
    unauthorizedListeners.delete(listener);
  };
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export interface ApiRequestOptions {
  method?: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
  body?: unknown;
  query?: Record<string, string | number | boolean | null | undefined>;
  signal?: AbortSignal;
  suppressUnauthorizedEvent?: boolean;
}

export async function apiRequest<T>(path: string, opts: ApiRequestOptions = {}): Promise<T> {
  const method = (opts.method ?? 'GET').toUpperCase();
  let url = path;
  if (opts.query) {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(opts.query)) {
      if (value !== undefined && value !== null && value !== '') {
        params.set(key, String(value));
      }
    }
    const qs = params.toString();
    if (qs.length > 0) {
      url += (url.includes('?') ? '&' : '?') + qs;
    }
  }

  const headers = new Headers();
  headers.set('Accept', 'application/json');

  if (!SAFE_METHODS.has(method)) {
    headers.set('X-NC-CSRF', '1');
  }

  let bodyStr: string | undefined;
  if (opts.body !== undefined) {
    headers.set('Content-Type', 'application/json');
    bodyStr = JSON.stringify(opts.body);
  }

  const response = await fetch(url, {
    method,
    credentials: 'include',
    headers,
    body: bodyStr,
    signal: opts.signal,
  });

  let payload: ApiEnvelope<T> | null = null;
  try {
    payload = (await response.json()) as ApiEnvelope<T>;
  } catch {
    payload = null;
  }

  if (!response.ok || !payload || !payload.ok) {
    const code = payload && !payload.ok ? payload.error.code : `HTTP_${response.status}`;
    const message =
      payload && !payload.ok
        ? payload.error.message
        : `请求失败（HTTP ${response.status}）`;
    const details = payload && !payload.ok ? payload.error.details : undefined;

    if (response.status === 401 && !opts.suppressUnauthorizedEvent) {
      for (const listener of unauthorizedListeners) {
        listener();
      }
    }

    throw new ApiClientError(response.status, code, message, details);
  }

  return payload.data;
}

// ============================================================================
// Domain & API Response Types (1:1 with apps/worker/src/api/routes/*.ts)
// ============================================================================

export interface AuthMeData {
  actor: string;
  method: 'session' | 'cf_access_sso' | 'cf_access_dual';
  email: string | null;
  mustChangePassword: boolean;
  cfAccessMode: 'off' | 'dual_layer' | 'sso_bypass';
  sessionExpiresAt: number | null;
}

export interface LoginResponseData {
  actor: string;
  mustChangePassword: boolean;
  expiresAt: number;
}

export interface DashboardProviderItem {
  id: string;
  providerType: ProviderType;
  name: string;
  enabled: boolean;
  priority: number;
  healthStatus: 'disabled' | 'paused' | 'degraded' | 'healthy';
  pauseReason: string | null;
  pausedUntil: number | null;
  consecutiveApiErrors: number;
  dailyBudgetCredits: number | null;
  usedTodayCredits: number;
  usedTodayDate: string | null;
  lastQuotaSyncedAt: number | null;
}

export interface DashboardAbnormalNode {
  nodeId: string;
  name: string;
  host: string;
  port: number;
  groupName: string | null;
  status: NodeStatus;
  gfwBlockScope?: GfwBlockScope;
  remediationHint?: string | null;
  explanationText: string | null;
  lastCheckedAt: number | null;
  lastStatusChangedAt: number | null;
  sourcePlanId: string | null;
  lastBatchId: string | null;
}

export interface DashboardBatchBrief {
  id: string;
  planId: string | null;
  planName: string | null;
  triggerType: string;
  status: string;
  currentStage: string | null;
  totalTasks: number;
  completedTasks: number;
  failedTasks: number;
  startedAt: number;
  finishedAt: number | null;
}

export interface DashboardSummaryData {
  nodeCounts: {
    totalNodes: number;
    enabledNodes: number;
    uncheckedNodes: number;
    byStatus: Record<NodeStatus, number>;
  };
  abnormalNodes: DashboardAbnormalNode[];
  nodeLatencyMatrix?: DashboardNodeLatencyItem[];
  providers: DashboardProviderItem[];
  latestBatches: DashboardBatchBrief[];
  dlqPendingCount: number;
  quotaEstimate: CostEstimateOutput;
}

export interface GroupEvidenceSummary {
  total: number;
  success: number;
  failed: number;
  successRatePct: number;
  avgRttMs?: number | null;
  minRttMs?: number | null;
  maxRttMs?: number | null;
  state: 'group_ok' | 'group_failed';
  failedProviderAccountIds: string[];
  controlConfirmedHealthy: boolean | null;
  byIpVersion?: {
    v4?: { total: number; success: number; avgRttMs: number | null; state: 'group_ok' | 'group_failed' };
    v6?: { total: number; success: number; avgRttMs: number | null; state: 'group_ok' | 'group_failed' };
  };
}

export interface DiscardedControlGroupSummary {
  key: string;
  providerAccountId: string;
  probeGroup: ProbeGroup;
  discardedObservations: number;
}

export interface DualStackSideSummary {
  total: number;
  success: number;
  failed: number;
  successRatePct: number;
  ok: boolean;
}

export interface VerdictEvidenceSummaryData {
  ruleVersion: string;
  probeCapability: ProbeCapability;
  totalObservations: number;
  validTcpCount: number;
  successTcpCount: number;
  totalTcpSuccessRatePct: number | null;
  cnTcpSuccessRatePct: number | null;
  overseasTcpSuccessRatePct: number | null;
  avgRttMs: number | null;
  probeErrorObservationCount: number;
  discardedControlGroups: DiscardedControlGroupSummary[];
  groups: Partial<Record<ProbeGroup, GroupEvidenceSummary>>;
  failedGroups: ProbeGroup[];
  failedCnIspGroups: ProbeGroup[];
  verifiedFailedCnIspGroups: ProbeGroup[];
  unverifiedFailedCnIspGroups: ProbeGroup[];
  hasValidOverseasTcp: boolean;
  singleRegionNoOverseas: boolean;
  dualStack: {
    ipv4: DualStackSideSummary | null;
    ipv6: DualStackSideSummary | null;
    anomaly: 'ipv4_failed_ipv6_ok' | 'ipv6_failed_ipv4_ok' | null;
  };
  hasUnknownConnectedIp: boolean;
  unknownConnectedIpCount: number;
  diagnostics: {
    icmpPing: { total: number; success: number; failed: number };
    dns: { total: number; success: number; failed: number };
    tlsSni: { total: number; success: number; failed: number };
  };
  diagnosticWarnings: Array<{
    checkType: 'dns' | 'tls_sni';
    failedCount: number;
    totalCount: number;
    failedGroups: ProbeGroup[];
    message: string;
  }>;
  thresholds: Thresholds;
}

export interface NodeCurrentStateData {
  status: NodeStatus;
  gfwBlockScope?: GfwBlockScope;
  remediationHint?: string | null;
  sourcePlanId: string | null;
  lastBatchId: string | null;
  lastCheckedAt: number | null;
  lastValidCheckAt: number | null;
  lastStatusChangedAt: number | null;
  ruleVersion: string | null;
  explanationText: string | null;
  evidenceSummary: VerdictEvidenceSummaryData | null;
}

export interface NodeListItem {
  id: string;
  name: string;
  host: string;
  port: number;
  sni: string | null;
  endpointKey: string;
  identityKey: string;
  transportFamily: TransportFamily;
  protocolHint: string | null;
  probeCapability: ProbeCapability;
  tags: string[];
  groupName: string | null;
  sourceType: string;
  sourceStatus: string;
  manualOverrides: string[];
  enabled: boolean;
  ipVersionOverride?: IpVersionOverride;
  detectedIpProtocol?: IpProtocol;
  ipProtocolSource?: IpProtocolSource;
  dnsResolvedIpv4?: string[];
  dnsResolvedIpv6?: string[];
  dnsCheckedAt?: number | null;
  dnsTtlExpiresAt?: number | null;
  dnsConflictWarning?: string | null;
  auxDiagnosticPorts?: number[];
  createdAt: number;
  updatedAt: number;
  currentState: NodeCurrentStateData | null;
}

export interface ProbeObservationItem {
  id: string;
  batchId: string;
  taskId: string;
  providerAccountId: string;
  targetKey: string;
  checkType: CheckType;
  probeCode: string;
  probeGroup: ProbeGroup;
  probeLabel: string | null;
  ipVersion: 4 | 6 | null;
  resolvedIp: string | null;
  connectedIpKnown: number | boolean;
  success: number | boolean;
  lossPct: number | null;
  rttMinMs: number | null;
  rttAvgMs: number | null;
  rttMaxMs: number | null;
  tlsCertSubject: string | null;
  errorClass: string;
  errorDetail: string | null;
  observedAt: number;
}

export interface NodeDetailData extends NodeListItem {
  planStates: Array<{
    planId: string;
    planName: string | null;
    status: NodeStatus;
    gfwBlockScope?: GfwBlockScope;
    remediationHint?: string | null;
    rawCandidateStatus: NodeStatus | null;
    consecutiveAbnormalRounds: number;
    consecutiveHealthyRounds: number;
    lastBatchId: string | null;
    lastCheckedAt: number | null;
    lastValidCheckAt: number | null;
    lastStatusChangedAt: number | null;
    ruleVersion: string | null;
    explanationText: string | null;
    evidenceSummary: VerdictEvidenceSummaryData | null;
  }>;
  subscriptions: Array<{
    subscriptionId: string;
    subscriptionName: string | null;
    sourceName: string | null;
    lastSeenAt: number;
    removedAt: number | null;
  }>;
  latestObservations: ProbeObservationItem[];
  auxObservations?: ProbeObservationItem[];
}

export interface NodeHistoryData {
  nodeId: string;
  summaries: Array<{
    id: string;
    batchId: string;
    planId: string | null;
    status: NodeStatus;
    gfwBlockScope?: GfwBlockScope;
    remediationHint?: string | null;
    ruleVersion: string | null;
    cnTcpSuccessRate: number | null;
    overseasTcpSuccessRate: number | null;
    avgRttMs: number | null;
    explanationText: string | null;
    evidenceSummary: VerdictEvidenceSummaryData | null;
    createdAt: number;
  }>;
  dailyStats: Array<{
    statDate: string;
    totalChecks: number;
    healthyChecks: number;
    abnormalChecks: number;
    indeterminateChecks: number;
    avgRttMs: number | null;
  }>;
}

export interface NodeDnsRefreshResponse {
  node: NodeListItem;
  dohOk: boolean;
  dohEndpoint: string | null;
  dohError: string | null;
  subrequestsUsed: number;
  detectedIpProtocol: IpProtocol;
  ipProtocolSource: IpProtocolSource;
  dnsResolvedIpv4: string[];
  dnsResolvedIpv6: string[];
  dnsCheckedAt: number | null;
  dnsTtlExpiresAt: number | null;
  dnsConflictWarning: string | null;
}

export interface NodeDnsRefreshBatchResponse {
  refreshedCount: number;
  failedCount?: number;
  queuedCount: number;
  totalTargets: number;
  refreshedHostCount: number;
  failedHostCount?: number;
  queuedHostCount: number;
  subrequestsUsed: number;
}

export interface AllowlistedEndpointPayload {
  name?: string | null;
  host: string;
  port: number;
  sni?: string | null;
  protocolHint?: string | null;
  transportFamily?: TransportFamily;
  tags?: string[];
  groupName?: string | null;
}

export interface ImportNodesResponse {
  addedCount: number;
  updatedCount: number;
  skippedCount: number;
  duplicateCount: number;
  strippedSecretCount: number;
  format: string;
  warnings: string[];
  insertedNodeIds: string[];
}

export interface SubscriptionItem {
  id: string;
  name: string;
  hasUrl: boolean;
  hasSecret: boolean;
  urlMasked: string;
  enabled: boolean;
  syncIntervalMin: number;
  lastSyncAt: number | null;
  lastSyncStatus: string | null;
  lastSyncError: string | null;
  nodeCount: number;
  createdAt: number;
  updatedAt: number;
}

export interface SubscriptionSyncResponse {
  subscriptionId: string;
  status: 'ok' | 'skipped_too_large' | 'error';
  shortCircuited?: boolean;
  nodeCount: number;
  addedCount: number;
  updatedCount: number;
  removedLinkCount?: number;
  markedRemovedFromSourceCount?: number;
  restoredCount?: number;
  strippedSecretCount?: number;
  error?: string | null;
  warnings?: string[];
}

export interface TargetSelector {
  mode: 'all' | 'group' | 'tags' | 'nodes';
  groups?: string[];
  tags?: string[];
  nodeIds?: string[];
}

export interface PlanItem {
  id: string;
  name: string;
  enabled: boolean;
  targetSelector: TargetSelector;
  cronExpr: string;
  visualSchedule: Record<string, unknown> | null;
  timezone: string;
  checkStrategy: CheckStrategy;
  enabledCheckTypes: CheckType[];
  stagesConfig: StagesConfig;
  pollingConfig: PollingConfig;
  thresholds: Thresholds;
  overlapPolicy: 'skip' | 'cancel_previous' | 'allow';
  missedRunPolicy: 'coalesce_once' | 'skip_missed';
  notificationPolicyId: string | null;
  nextRunAtUtc: number | null;
  lastRunAtUtc: number | null;
  createdAt: number;
  updatedAt: number;
}

export interface BatchListItem {
  id: string;
  planId: string | null;
  planName: string | null;
  nodeCount: number;
  triggerType: string;
  mutateHysteresis: boolean;
  sendNotifications: boolean;
  scheduledForUtc: number | null;
  status: string;
  currentStage: string | null;
  ruleVersion: string;
  totalTasks: number;
  completedTasks: number;
  failedTasks: number;
  deadlineAt: number;
  startedAt: number;
  finishedAt: number | null;
}

export interface BatchDetailData {
  batch: Omit<BatchListItem, 'nodeCount'>;
  snapshot: {
    planId: string | null;
    planName: string | null;
    nodes: Array<{
      id: string;
      name: string;
      host: string;
      port: number;
      sni: string | null;
      endpointKey: string;
      probeCapability: ProbeCapability;
    }>;
  };
  tasks: Array<{
    id: string;
    providerAccountId: string;
    targetKey: string;
    checkType: CheckType;
    phase: string;
    targetHost: string;
    targetPort: number | null;
    targetSni: string | null;
    externalTaskId: string | null;
    stage: string;
    pollCount: number;
    costUnits: number;
    errorCode: string | null;
    errorMessage: string | null;
    updatedAt: number;
  }>;
  observations: ProbeObservationItem[];
  observationsByTarget: Record<
    string,
    {
      ipv4: ProbeObservationItem[];
      ipv6: ProbeObservationItem[];
      unknown: ProbeObservationItem[];
      byProbeGroup: Record<ProbeGroup, ProbeObservationItem[]>;
    }
  >;
  nodeSummaries: Array<{
    id: string;
    batchId: string;
    planId: string | null;
    nodeId: string;
    nodeName: string | null;
    host: string | null;
    port: number | null;
    endpointKey: string | null;
    status: NodeStatus;
    ruleVersion: string;
    cnTcpSuccessRate: number | null;
    overseasTcpSuccessRate: number | null;
    avgRttMs: number | null;
    explanationText: string | null;
    evidenceSummary: VerdictEvidenceSummaryData | null;
    createdAt: number;
  }>;
}

export interface DlqMessageItem {
  id: string;
  messageType: string;
  batchId: string | null;
  payload: Record<string, unknown> | null;
  errorSummary: string;
  status: 'pending' | 'replayed' | 'dismissed';
  canReplay: boolean;
  receivedAt: number;
  handledAt: number | null;
}

export interface ProviderAccountItem {
  id: string;
  providerType: ProviderType;
  name: string;
  enabled: boolean;
  priority: number;
  hasSecret: boolean;
  hasCredentials: boolean;
  credentialsMasked: string | Record<string, unknown> | null;
  config: Record<string, unknown>;
  capabilities: Record<string, unknown>;
  dailyBudgetCredits: number | null;
  usedTodayCredits: number;
  usedTodayDate: string | null;
  pauseReason: string | null;
  pausedUntil: number | null;
  consecutiveApiErrors: number;
  lastQuota: Record<string, unknown> | null;
  lastQuotaSyncedAt: number | null;
  createdAt: number;
  updatedAt: number;
}

export interface SelfHostedAgentItem {
  id: string;
  providerAccountId: string;
  name: string;
  baseUrl: string;
  hasSecret: boolean;
  secretMasked: string;
  country: string | null;
  region: string | null;
  isp: string | null;
  probeGroup: ProbeGroup;
  supportsIpv6: boolean;
  supportsIcmp: boolean;
  supportsCustomSniTls: boolean;
  enabled: boolean;
  online: boolean;
  lastHealthAt: number | null;
  createdAt: number;
  updatedAt: number;
}

export interface ProbeCatalogCacheItem {
  id: string;
  providerAccountId: string;
  probeCode: string;
  displayName: string;
  country: string | null;
  region: string | null;
  isp: string | null;
  probeGroup: ProbeGroup;
  supportsIpv6: boolean;
  online: boolean;
  syncedAt: number;
}

export interface NotificationChannelItem {
  id: string;
  name: string;
  channelType: string;
  enabled: boolean;
  hasSecret: boolean;
  configMasked: Record<string, unknown>;
  createdAt: number;
  updatedAt: number;
}

export interface QuietHoursConfig {
  enabled: boolean;
  start: string;
  end: string;
  timezone: string;
  morningDigest: boolean;
}

export interface NotificationPolicyItem {
  id: string;
  name: string;
  channelIds: string[];
  contentMode: 'abnormal_only' | 'all_nodes';
  aggregationMode: 'batch_summary' | 'per_node';
  triggerMode: 'every_run' | 'state_change_only' | 'incident_and_recovery';
  cooldownMin: number;
  repeatIntervalHr: number;
  quietHours: QuietHoursConfig | null;
  systemAlertsEnabled: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface NotificationLogItem {
  id: string;
  batchId: string | null;
  planId: string | null;
  nodeId: string | null;
  channelId: string;
  alertType: string;
  status: string;
  attempts: number;
  errorMessage: string | null;
  sentAt: number;
}

export interface RuntimeSettingsDoc {
  defaultTimezone: string;
  defaultPollIntervalSec: number;
  defaultMaxPollAttempts: number;
  defaultDeadlineSec: number;
  defaultChunkSize: number;
  queueSaverMode: boolean;
  controlTargets: {
    domestic: Array<{ host: string; port: number }>;
    overseas: Array<{ host: string; port: number }>;
    domesticV6?: Array<{ host: string; port: number }>;
    overseasV6?: Array<{ host: string; port: number }>;
  };
  retentionDays: {
    observations: number;
    batches: number;
    daily: number;
  };
  dohEndpoints?: string[];
  dnsCacheDefaultTtlSec?: number;
  defaultDualStackPolicy?: DualStackPolicy;
  globalAuxDiagnosticPorts?: number[];
  ipv6FallbackProviderIds?: string[];
}

export interface CostModelSettingsDoc {
  cfPlan: CfPlan;
  warnPct: number;
  dangerPct: number;
  avgUiReqDay: number;
  reviewTriggerRatio: number;
}

export interface CfAccessSettingsDoc {
  mode: 'off' | 'dual_layer' | 'sso_bypass';
  teamDomain: string | null;
  aud: string | null;
  allowedEmails: string[];
}

export interface SettingsGetResponse {
  runtime: RuntimeSettingsDoc;
  cost_model: CostModelSettingsDoc;
  cf_access: CfAccessSettingsDoc;
  auth: {
    initialized: boolean;
    mustChangePassword: boolean;
    updatedAt: number | null;
    hashVersion: string | null;
  };
  zeroCostPreset: CostEstimateInput;
}

// ============================================================================
// Structured Endpoint Client
// ============================================================================

export const api = {
  auth: {
    me: () => apiRequest<AuthMeData>('/api/v1/auth/me', { suppressUnauthorizedEvent: true }),
    login: (password: string) =>
      apiRequest<LoginResponseData>('/api/v1/auth/login', {
        method: 'POST',
        body: { password },
        suppressUnauthorizedEvent: true,
      }),
    logout: () => apiRequest<{ loggedOut: boolean }>('/api/v1/auth/logout', { method: 'POST' }),
    changePassword: (currentPassword: string, newPassword: string) =>
      apiRequest<{ passwordChanged: boolean; sessionsRevoked: boolean }>('/api/v1/auth/password', {
        method: 'POST',
        body: { currentPassword, newPassword },
      }),
  },

  dashboard: {
    summary: () => apiRequest<DashboardSummaryData>('/api/v1/dashboard/summary'),
  },

  nodes: {
    list: (query?: {
      status?: string;
      group?: string;
      tag?: string;
      search?: string;
      enabled?: string;
      probeCapability?: string;
      sourceStatus?: string;
      limit?: number;
      offset?: number;
    }) =>
      apiRequest<{
        total: number;
        limit: number;
        offset: number;
        items: NodeListItem[];
        facets: { groups: string[]; tags: string[] };
      }>('/api/v1/nodes', { query }),
    create: (body: {
      name?: string;
      host: string;
      port: number;
      sni?: string | null;
      protocolHint?: string | null;
      groupName?: string | null;
      tags?: string[];
      ipVersionOverride?: IpVersionOverride;
      auxDiagnosticPorts?: number[];
      enabled?: boolean;
    }) => apiRequest<NodeListItem>('/api/v1/nodes', { method: 'POST', body }),
    importEndpoints: (body: {
      endpoints: AllowlistedEndpointPayload[];
      groupName?: string | null;
      tags?: string[];
    }) => apiRequest<ImportNodesResponse>('/api/v1/nodes/import', { method: 'POST', body }),
    detail: (id: string) => apiRequest<NodeDetailData>(`/api/v1/nodes/${encodeURIComponent(id)}`),
    history: (id: string, query?: { days?: number; limit?: number; planId?: string }) =>
      apiRequest<NodeHistoryData>(`/api/v1/nodes/${encodeURIComponent(id)}/history`, { query }),
    update: (
      id: string,
      body: Partial<{
        name: string;
        host: string;
        port: number;
        sni: string | null;
        protocolHint: string | null;
        transportFamily: TransportFamily;
        tags: string[];
        groupName: string | null;
        ipVersionOverride: IpVersionOverride;
        auxDiagnosticPorts: number[];
        enabled: boolean;
        clearManualOverrides: boolean;
      }>,
    ) => apiRequest<NodeListItem>(`/api/v1/nodes/${encodeURIComponent(id)}`, { method: 'PATCH', body }),
    remove: (id: string) =>
      apiRequest<{ deleted: boolean; id: string }>(`/api/v1/nodes/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    refreshDns: (id: string) =>
      apiRequest<NodeDnsRefreshResponse>(
        `/api/v1/nodes/${encodeURIComponent(id)}/refresh-dns`,
        { method: 'POST' },
      ),
    refreshDnsBatch: (body?: { nodeIds?: string[] }) =>
      apiRequest<NodeDnsRefreshBatchResponse>('/api/v1/nodes/refresh-dns-batch', {
        method: 'POST',
        body: body ?? {},
      }),
    checkNow: (
      id: string,
      body: {
        planId?: string | null;
        enabledCheckTypes?: CheckType[];
        checkStrategy?: CheckStrategy;
        mutateHysteresis: boolean;
        sendNotifications: boolean;
      },
    ) =>
      apiRequest<{ batchId: string; nodeId: string }>(
        `/api/v1/nodes/${encodeURIComponent(id)}/check-now`,
        { method: 'POST', body },
      ),
    batchCheckNow: (body: {
      nodeIds: string[];
      planId?: string | null;
      enabledCheckTypes?: CheckType[];
      checkStrategy?: CheckStrategy;
      mutateHysteresis: boolean;
      sendNotifications: boolean;
    }) =>
      apiRequest<{ batchId: string; nodeIds: string[]; nodeCount: number }>(
        '/api/v1/nodes/check-now',
        { method: 'POST', body },
      ),
  },

  subscriptions: {
    list: () => apiRequest<{ items: SubscriptionItem[] }>('/api/v1/subscriptions'),
    create: (body: { name: string; url: string; enabled: boolean; syncIntervalMin: number }) =>
      apiRequest<SubscriptionItem>('/api/v1/subscriptions', { method: 'POST', body }),
    update: (
      id: string,
      body: Partial<{ name: string; url: string; enabled: boolean; syncIntervalMin: number }>,
    ) =>
      apiRequest<SubscriptionItem>(`/api/v1/subscriptions/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body,
      }),
    remove: (id: string) =>
      apiRequest<{ deleted: boolean; id: string }>(`/api/v1/subscriptions/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    sync: (id: string) =>
      apiRequest<SubscriptionSyncResponse>(`/api/v1/subscriptions/${encodeURIComponent(id)}/sync`, {
        method: 'POST',
      }),
  },

  plans: {
    list: () => apiRequest<{ items: PlanItem[] }>('/api/v1/plans'),
    previewCron: (body: { cronExpr: string; timezone: string; count?: number }) =>
      apiRequest<{ cronExpr: string; timezone: string; nextRuns: string[] }>(
        '/api/v1/plans/preview-cron',
        { method: 'POST', body },
      ),
    create: (body: {
      name: string;
      enabled: boolean;
      targetSelector: TargetSelector;
      cronExpr: string;
      visualSchedule?: Record<string, unknown> | null;
      timezone: string;
      checkStrategy: CheckStrategy;
      enabledCheckTypes: CheckType[];
      stagesConfig: StagesConfig;
      pollingConfig: PollingConfig;
      thresholds?: Partial<Thresholds>;
      overlapPolicy?: 'skip' | 'cancel_previous' | 'allow';
      missedRunPolicy?: 'coalesce_once' | 'skip_missed';
      notificationPolicyId?: string | null;
    }) => apiRequest<PlanItem>('/api/v1/plans', { method: 'POST', body }),
    update: (id: string, body: Record<string, unknown>) =>
      apiRequest<PlanItem>(`/api/v1/plans/${encodeURIComponent(id)}`, { method: 'PATCH', body }),
    remove: (id: string) =>
      apiRequest<{ deleted: boolean; id: string }>(`/api/v1/plans/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    runNow: (id: string, body?: { mutateHysteresis?: boolean; sendNotifications?: boolean }) =>
      apiRequest<{ batchId: string; planId: string }>(
        `/api/v1/plans/${encodeURIComponent(id)}/run-now`,
        { method: 'POST', body: body ?? {} },
      ),
  },

  batches: {
    list: (query?: {
      planId?: string;
      status?: string;
      triggerType?: string;
      limit?: number;
      offset?: number;
    }) =>
      apiRequest<{ total: number; limit: number; offset: number; items: BatchListItem[] }>(
        '/api/v1/batches',
        { query },
      ),
    detail: (id: string) => apiRequest<BatchDetailData>(`/api/v1/batches/${encodeURIComponent(id)}`),
  },

  dlq: {
    list: (query?: { status?: string; limit?: number; offset?: number }) =>
      apiRequest<{ total: number; limit: number; offset: number; items: DlqMessageItem[] }>(
        '/api/v1/dlq',
        { query },
      ),
    replay: (id: string) =>
      apiRequest<{ id: string; action: string; newBatchId?: string }>(
        `/api/v1/dlq/${encodeURIComponent(id)}/replay`,
        { method: 'POST' },
      ),
    dismiss: (id: string) =>
      apiRequest<{ id: string; status: string; handledAt: number }>(
        `/api/v1/dlq/${encodeURIComponent(id)}/dismiss`,
        { method: 'POST' },
      ),
  },

  providers: {
    list: () => apiRequest<{ items: ProviderAccountItem[] }>('/api/v1/providers'),
    create: (body: {
      providerType: ProviderType;
      name: string;
      enabled: boolean;
      priority: number;
      credentials?: string | Record<string, unknown> | null;
      config?: Record<string, unknown>;
      dailyBudgetCredits?: number | null;
    }) => apiRequest<ProviderAccountItem>('/api/v1/providers', { method: 'POST', body }),
    update: (id: string, body: Record<string, unknown>) =>
      apiRequest<ProviderAccountItem>(`/api/v1/providers/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body,
      }),
    remove: (id: string) =>
      apiRequest<{ deleted: boolean; id: string }>(`/api/v1/providers/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    resume: (id: string) =>
      apiRequest<ProviderAccountItem>(`/api/v1/providers/${encodeURIComponent(id)}/resume`, {
        method: 'POST',
      }),
    syncProbes: (id: string) =>
      apiRequest<{ providerAccountId: string; syncedCount: number; syncedAt: number }>(
        `/api/v1/providers/${encodeURIComponent(id)}/sync-probes`,
        { method: 'POST' },
      ),
    listProbes: (id: string, query?: { probeGroup?: ProbeGroup }) =>
      apiRequest<{ items: ProbeCatalogCacheItem[] }>(
        `/api/v1/providers/${encodeURIComponent(id)}/probes`,
        { query },
      ),
    test: (id: string) =>
      apiRequest<Record<string, unknown>>(`/api/v1/providers/${encodeURIComponent(id)}/test`, {
        method: 'POST',
      }),
    listAgents: (providerId: string) =>
      apiRequest<{ items: SelfHostedAgentItem[] }>(
        `/api/v1/providers/${encodeURIComponent(providerId)}/agents`,
      ),
    createAgent: (
      providerId: string,
      body: {
        name: string;
        baseUrl: string;
        secret: string;
        country?: string | null;
        region?: string | null;
        isp?: string | null;
        probeGroup: ProbeGroup;
        supportsIpv6: boolean;
        supportsIcmp: boolean;
        supportsCustomSniTls: boolean;
        enabled: boolean;
      },
    ) =>
      apiRequest<SelfHostedAgentItem>(
        `/api/v1/providers/${encodeURIComponent(providerId)}/agents`,
        { method: 'POST', body },
      ),
    updateAgent: (providerId: string, agentId: string, body: Record<string, unknown>) =>
      apiRequest<SelfHostedAgentItem>(
        `/api/v1/providers/${encodeURIComponent(providerId)}/agents/${encodeURIComponent(agentId)}`,
        { method: 'PATCH', body },
      ),
    removeAgent: (providerId: string, agentId: string) =>
      apiRequest<{ deleted: boolean; id: string }>(
        `/api/v1/providers/${encodeURIComponent(providerId)}/agents/${encodeURIComponent(agentId)}`,
        { method: 'DELETE' },
      ),
    checkAgentHealth: (providerId: string, agentId: string) =>
      apiRequest<{
        id: string;
        online: boolean;
        httpStatus: number | null;
        latencyMs?: number;
        error?: string;
        checkedAt: number;
      }>(
        `/api/v1/providers/${encodeURIComponent(providerId)}/agents/${encodeURIComponent(agentId)}/health`,
        { method: 'POST' },
      ),
  },

  notifications: {
    listChannels: () =>
      apiRequest<{ items: NotificationChannelItem[] }>('/api/v1/notifications/channels'),
    createChannel: (body: {
      name: string;
      channelType: string;
      enabled: boolean;
      config: Record<string, unknown>;
    }) =>
      apiRequest<NotificationChannelItem>('/api/v1/notifications/channels', {
        method: 'POST',
        body,
      }),
    updateChannel: (
      id: string,
      body: Partial<{ name: string; enabled: boolean; config: Record<string, unknown> }>,
    ) =>
      apiRequest<NotificationChannelItem>(`/api/v1/notifications/channels/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body,
      }),
    removeChannel: (id: string) =>
      apiRequest<{ deleted: boolean; id: string }>(
        `/api/v1/notifications/channels/${encodeURIComponent(id)}`,
        { method: 'DELETE' },
      ),
    testChannel: (id: string, body?: { title?: string; content?: string }) =>
      apiRequest<{
        delivery: {
          ok: boolean;
          httpStatus?: number;
          chunksSent: number;
          errorCode?: string;
          errorMessage?: string;
        };
      }>(`/api/v1/notifications/channels/${encodeURIComponent(id)}/test`, {
        method: 'POST',
        body: body ?? {},
      }),
    listPolicies: () =>
      apiRequest<{ items: NotificationPolicyItem[] }>('/api/v1/notifications/policies'),
    createPolicy: (body: Omit<NotificationPolicyItem, 'id' | 'createdAt' | 'updatedAt'>) =>
      apiRequest<NotificationPolicyItem>('/api/v1/notifications/policies', {
        method: 'POST',
        body,
      }),
    updatePolicy: (id: string, body: Record<string, unknown>) =>
      apiRequest<NotificationPolicyItem>(`/api/v1/notifications/policies/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body,
      }),
    removePolicy: (id: string) =>
      apiRequest<{ deleted: boolean; id: string }>(
        `/api/v1/notifications/policies/${encodeURIComponent(id)}`,
        { method: 'DELETE' },
      ),
    listLogs: (query?: { channelId?: string; status?: string; limit?: number; offset?: number }) =>
      apiRequest<{ total: number; limit: number; offset: number; items: NotificationLogItem[] }>(
        '/api/v1/notifications/logs',
        { query },
      ),
  },

  settings: {
    get: () => apiRequest<SettingsGetResponse>('/api/v1/settings'),
    patch: (body: {
      runtime?: Partial<RuntimeSettingsDoc>;
      cost_model?: Partial<CostModelSettingsDoc>;
      cf_access?: Partial<CfAccessSettingsDoc>;
    }) => apiRequest<SettingsGetResponse>('/api/v1/settings', { method: 'PATCH', body }),
    getUpdateStatus: () => apiRequest<SystemUpdateCheckData>('/api/v1/settings/update-check'),
    checkUpdateNow: () =>
      apiRequest<SystemUpdateCheckData>('/api/v1/settings/update-check', { method: 'POST' }),
    costEstimate: (body?: Partial<CostEstimateInput> & { useLiveData?: boolean }) =>
      apiRequest<{
        input: CostEstimateInput;
        estimate: CostEstimateOutput;
        preset: CostEstimateInput;
      }>('/api/v1/settings/cost-estimate', { method: 'POST', body: body ?? { useLiveData: true } }),
    exportBackup: () => apiRequest<Record<string, unknown>>('/api/v1/settings/backup/export'),
    importBackup: (body: Record<string, unknown>) =>
      apiRequest<{
        imported: {
          settings: string[];
          nodesAdded: number;
          nodesSkipped: number;
          plansUpserted: number;
          policiesUpserted: number;
        };
      }>('/api/v1/settings/backup/import', { method: 'POST', body }),
  },
};
