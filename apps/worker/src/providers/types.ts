import type {
  BillingModel,
  CheckType,
  Ipv6Mode,
  NormalizedObservation,
  ObservationErrorClass,
  ProbeGroup,
  ProbeSelection,
} from '@nodecheck/shared';
import { type Logger, redactSensitive } from '../security/redact';

export type {
  BillingModel,
  CheckType,
  Ipv6Mode,
  NormalizedObservation,
  ObservationErrorClass,
  ProbeGroup,
  ProbeSelection,
};

export const ProviderTypeValues = ['globalping', 'self_hosted', 'bt_probe', 'tcptest'] as const;
export type ProviderType = (typeof ProviderTypeValues)[number];

export const PauseReasonValues = ['daily_budget', 'quota_exhausted', 'circuit_open'] as const;
export type PauseReason = (typeof PauseReasonValues)[number];

export const ProviderErrorCodeValues = [
  'TARGET_UNREACHABLE',
  'PROBE_UNAVAILABLE',
  'PROVIDER_RATE_LIMITED',
  'PROVIDER_QUOTA_EXHAUSTED',
  'PROVIDER_OUTAGE',
  'SUBMIT_TIMEOUT_UNCERTAIN',
] as const;
export type ProviderErrorCode = (typeof ProviderErrorCodeValues)[number];

export interface ProviderErrorOptions {
  retryAfterSec?: number;
  httpStatus?: number;
  providerType?: ProviderType;
  cause?: unknown;
}

export class ProviderError extends Error {
  readonly code: ProviderErrorCode;
  readonly retryAfterSec?: number;
  readonly httpStatus?: number;
  readonly providerType?: ProviderType;

  constructor(code: ProviderErrorCode, message: string, options?: ProviderErrorOptions) {
    const safeMessage = String(redactSensitive(message));
    const safeCause = options?.cause !== undefined ? redactSensitive(options.cause) : undefined;
    super(safeMessage, safeCause !== undefined ? { cause: safeCause } : undefined);
    this.name = 'ProviderError';
    this.code = code;
    if (options?.retryAfterSec !== undefined) {
      this.retryAfterSec = options.retryAfterSec;
    }
    if (options?.httpStatus !== undefined) {
      this.httpStatus = options.httpStatus;
    }
    if (options?.providerType !== undefined) {
      this.providerType = options.providerType;
    }
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export function isProviderError(err: unknown): err is ProviderError {
  return err instanceof ProviderError;
}

export interface ProviderCapabilities {
  supportsTcpPing: boolean;
  supportsIcmpPing: boolean;
  supportsDns: boolean;
  supportsCustomSniTls: boolean;
  supportsIpv6: boolean;
  returnsConnectedIp: boolean;
  supportsIdempotencyKey: boolean;
  billingModel: BillingModel;
  resultTtlSec: number | null;
  recommendedMinPollSec: number;
}

export interface AdapterContext {
  signal?: AbortSignal;
  logger?: Logger;
  nowMs?: number;
  requestId?: string;
}

export interface ProbeCatalogItem {
  probeCode: string;
  displayName: string;
  country?: string | null;
  region?: string | null;
  city?: string | null;
  isp?: string | null;
  asn?: number | null;
  probeGroup: ProbeGroup;
  supportsIpv6: boolean;
  online: boolean;
}

export interface ProviderQuotaSnapshot {
  billingModel: BillingModel;
  remainingCredits?: number | null;
  totalCredits?: number | null;
  rateLimitLimit?: number | null;
  rateLimitRemaining?: number | null;
  rateLimitResetSec?: number | null;
  authenticated?: boolean;
  raw?: Record<string, unknown>;
  syncedAt: number;
}

export interface SubmitCheckRequest {
  idempotencyKey: string;
  checkType: CheckType;
  targetHost: string;
  targetPort?: number;
  targetSni?: string;
  ipVersion?: 4 | 6 | 'auto';
  resolvedTargetIp?: string | null;
  probeSelection: ProbeSelection;
  timeoutMs: number;
}

export interface SubmitCheckResult {
  mode: 'async' | 'sync';
  externalTaskId?: string;
  immediateObservations?: NormalizedObservation[];
  estimatedCredits?: number;
  rateLimitRemaining?: number;
}

export type PollCheckStatus = 'in_progress' | 'completed' | 'partial' | 'expired' | 'failed';

export interface PollCheckResult {
  status: PollCheckStatus;
  observations: NormalizedObservation[];
  actualCredits?: number;
  retryAfterSec?: number;
}

export interface ProbeProviderAdapter {
  readonly type: ProviderType;
  getCapabilities(): ProviderCapabilities;
  listProbes(ctx: AdapterContext): Promise<ProbeCatalogItem[]>;
  getQuota(ctx: AdapterContext): Promise<ProviderQuotaSnapshot | null>;
  submitCheck(ctx: AdapterContext, req: SubmitCheckRequest): Promise<SubmitCheckResult>;
  pollResult(ctx: AdapterContext, externalTaskId: string): Promise<PollCheckResult>;
}
