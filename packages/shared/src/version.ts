import { z } from 'zod';

export const DEFAULT_UPDATE_REPOSITORY = 'Lord2333/NodeCheck' as const;
export const UPDATE_REPOSITORY_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

export const SystemUpdateSourceSchema = z.enum(['github_release', 'github_package_json']);
export type SystemUpdateSource = z.infer<typeof SystemUpdateSourceSchema>;

export const SystemUpdateCheckDataSchema = z.object({
  currentVersion: z.string(),
  latestVersion: z.string().nullable(),
  hasUpdate: z.boolean(),
  source: SystemUpdateSourceSchema.nullable(),
  repository: z.string(),
  releaseUrl: z.string().nullable(),
  releaseTitle: z.string().nullable(),
  releaseNotes: z.string().nullable(),
  publishedAt: z.string().nullable(),
  checkedAt: z.number().int().nullable(),
  cached: z.boolean(),
  error: z.string().nullable(),
});

export type SystemUpdateCheckData = z.infer<typeof SystemUpdateCheckDataSchema>;

export interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

const SEMVER_RE =
  /^[vV]?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/;
const NUMERIC_ID_RE = /^\d+$/;

export function parseSemver(raw: string): ParsedSemver | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const match = SEMVER_RE.exec(trimmed);
  if (!match) return null;

  const major = Number.parseInt(match[1]!, 10);
  const minor = Number.parseInt(match[2]!, 10);
  const patch = Number.parseInt(match[3]!, 10);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }

  const preRaw = match[4];
  const prerelease = preRaw
    ? preRaw
        .split('.')
        .map((part) => part.trim())
        .filter((part) => part.length > 0)
    : [];

  return { major, minor, patch, prerelease };
}

export function formatDisplayVersion(raw: string): string | null {
  const parsed = parseSemver(raw);
  if (!parsed) return null;
  const base = `V${parsed.major}.${parsed.minor}.${parsed.patch}`;
  return parsed.prerelease.length > 0 ? `${base}-${parsed.prerelease.join('.')}` : base;
}

function comparePrereleaseIdentifiers(a: string, b: string): number {
  const aNum = NUMERIC_ID_RE.test(a);
  const bNum = NUMERIC_ID_RE.test(b);
  if (aNum && bNum) {
    const diff = Number.parseInt(a, 10) - Number.parseInt(b, 10);
    return diff === 0 ? 0 : diff > 0 ? 1 : -1;
  }
  if (aNum && !bNum) return -1;
  if (!aNum && bNum) return 1;
  if (a === b) return 0;
  return a > b ? 1 : -1;
}

export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;

  if (pa.major !== pb.major) return pa.major > pb.major ? 1 : -1;
  if (pa.minor !== pb.minor) return pa.minor > pb.minor ? 1 : -1;
  if (pa.patch !== pb.patch) return pa.patch > pb.patch ? 1 : -1;

  const aPre = pa.prerelease;
  const bPre = pb.prerelease;
  if (aPre.length === 0 && bPre.length === 0) return 0;
  if (aPre.length === 0) return 1;
  if (bPre.length === 0) return -1;

  const len = Math.max(aPre.length, bPre.length);
  for (let i = 0; i < len; i++) {
    const idA = aPre[i];
    const idB = bPre[i];
    if (idA === undefined) return -1;
    if (idB === undefined) return 1;
    const cmp = comparePrereleaseIdentifiers(idA, idB);
    if (cmp !== 0) return cmp;
  }
  return 0;
}

export function isVersionNewer(candidate: string | null | undefined, current: string): boolean {
  if (!candidate) return false;
  if (!parseSemver(candidate) || !parseSemver(current)) return false;
  return compareSemver(candidate, current) > 0;
}
