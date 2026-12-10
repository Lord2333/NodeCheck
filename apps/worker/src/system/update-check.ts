import {
  APP_SEMVER,
  DEFAULT_UPDATE_REPOSITORY,
  UPDATE_REPOSITORY_RE,
  formatDisplayVersion,
  isVersionNewer,
  type SystemUpdateCheckData,
  type SystemUpdateSource,
} from '@nodecheck/shared';
import { eq } from 'drizzle-orm';
import type { AppDb } from '../db/client';
import { appSettings } from '../db/schema';

export const SYSTEM_UPDATE_SETTING_KEY = 'system_update' as const;
export const SYSTEM_UPDATE_CACHE_TTL_MS = 6 * 60 * 60 * 1000;
export const SYSTEM_UPDATE_FETCH_TIMEOUT_MS = 6_000;
const MAX_RELEASE_NOTES_LENGTH = 2000;

interface CachedSystemUpdateDoc {
  repository: string;
  latestVersion: string | null;
  source: SystemUpdateSource | null;
  releaseUrl: string | null;
  releaseTitle: string | null;
  releaseNotes: string | null;
  publishedAt: string | null;
  checkedAt: number;
}

export interface SystemUpdateCheckOptions {
  force?: boolean;
  nowMs?: number;
  currentSemver?: string;
  repository?: string;
  fetchFn?: typeof fetch;
}

function sanitizeRepository(raw?: string): string {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  return UPDATE_REPOSITORY_RE.test(trimmed) ? trimmed : DEFAULT_UPDATE_REPOSITORY;
}

function sanitizeGithubUrl(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return fallback;
  }
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol === 'https:' && parsed.hostname === 'github.com') {
      return parsed.toString();
    }
    return fallback;
  } catch {
    return fallback;
  }
}

function truncateReleaseNotes(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.length <= MAX_RELEASE_NOTES_LENGTH) {
    return trimmed;
  }
  return `${trimmed.slice(0, MAX_RELEASE_NOTES_LENGTH - 1)}…`;
}

function parseCachedDoc(rawJson: string | null | undefined): CachedSystemUpdateDoc | null {
  if (!rawJson) return null;
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const obj = parsed as Record<string, unknown>;
    const repository = sanitizeRepository(
      typeof obj.repository === 'string' ? obj.repository : undefined,
    );
    const latestVersion =
      typeof obj.latestVersion === 'string' ? formatDisplayVersion(obj.latestVersion) : null;
    const source: SystemUpdateSource | null =
      obj.source === 'github_release' || obj.source === 'github_package_json' ? obj.source : null;
    const checkedAt = typeof obj.checkedAt === 'number' && Number.isFinite(obj.checkedAt)
      ? Math.trunc(obj.checkedAt)
      : null;
    if (checkedAt === null) return null;
    const fallbackUrl =
      source === 'github_release'
        ? `https://github.com/${repository}/releases`
        : `https://github.com/${repository}`;
    return {
      repository,
      latestVersion,
      source,
      releaseUrl: sanitizeGithubUrl(obj.releaseUrl, fallbackUrl),
      releaseTitle: typeof obj.releaseTitle === 'string' && obj.releaseTitle.trim()
        ? obj.releaseTitle.trim()
        : null,
      releaseNotes: truncateReleaseNotes(obj.releaseNotes),
      publishedAt: typeof obj.publishedAt === 'string' && obj.publishedAt.trim()
        ? obj.publishedAt.trim()
        : null,
      checkedAt,
    };
  } catch {
    return null;
  }
}

interface UpstreamVersionResult {
  latestVersion: string;
  source: SystemUpdateSource;
  releaseUrl: string;
  releaseTitle: string | null;
  releaseNotes: string | null;
  publishedAt: string | null;
}

async function fetchFromGithubRelease(
  repository: string,
  currentSemver: string,
  fetchFn: typeof fetch,
): Promise<{ result: UpstreamVersionResult | null; reason: string | null }> {
  const url = `https://api.github.com/repos/${repository}/releases/latest`;
  try {
    const res = await fetchFn(url, {
      method: 'GET',
      headers: {
        Accept: 'application/vnd.github+json',
        'User-Agent': `NodeCheck/${currentSemver}`,
      },
      signal: AbortSignal.timeout(SYSTEM_UPDATE_FETCH_TIMEOUT_MS),
    });
    if (!res.ok) {
      return { result: null, reason: `GitHub Releases HTTP ${res.status}` };
    }
    const payload = (await res.json()) as Record<string, unknown>;
    if (payload.draft === true) {
      return { result: null, reason: 'GitHub latest release is draft' };
    }
    const rawTag =
      typeof payload.tag_name === 'string' && payload.tag_name.trim()
        ? payload.tag_name
        : typeof payload.name === 'string'
          ? payload.name
          : '';
    const latestVersion = formatDisplayVersion(rawTag);
    if (!latestVersion) {
      return { result: null, reason: 'GitHub Release tag is not valid SemVer' };
    }
    const fallbackReleaseUrl = `https://github.com/${repository}/releases`;
    return {
      result: {
        latestVersion,
        source: 'github_release',
        releaseUrl: sanitizeGithubUrl(payload.html_url, fallbackReleaseUrl),
        releaseTitle:
          typeof payload.name === 'string' && payload.name.trim()
            ? payload.name.trim()
            : latestVersion,
        releaseNotes: truncateReleaseNotes(payload.body),
        publishedAt:
          typeof payload.published_at === 'string' && payload.published_at.trim()
            ? payload.published_at.trim()
            : null,
      },
      reason: null,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { result: null, reason: `GitHub Releases 请求失败: ${msg}` };
  }
}

async function fetchFromGithubPackageJson(
  repository: string,
  currentSemver: string,
  fetchFn: typeof fetch,
): Promise<{ result: UpstreamVersionResult | null; reason: string | null }> {
  const url = `https://raw.githubusercontent.com/${repository}/main/package.json`;
  try {
    const res = await fetchFn(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'User-Agent': `NodeCheck/${currentSemver}`,
      },
      signal: AbortSignal.timeout(SYSTEM_UPDATE_FETCH_TIMEOUT_MS),
    });
    if (!res.ok) {
      return { result: null, reason: `package.json HTTP ${res.status}` };
    }
    const payload = (await res.json()) as Record<string, unknown>;
    const rawVersion = typeof payload.version === 'string' ? payload.version : '';
    const latestVersion = formatDisplayVersion(rawVersion);
    if (!latestVersion) {
      return { result: null, reason: 'package.json version is not valid SemVer' };
    }
    return {
      result: {
        latestVersion,
        source: 'github_package_json',
        releaseUrl: `https://github.com/${repository}`,
        releaseTitle: null,
        releaseNotes: null,
        publishedAt: null,
      },
      reason: null,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { result: null, reason: `package.json 请求失败: ${msg}` };
  }
}

export async function getSystemUpdateStatus(
  db: AppDb,
  opts: SystemUpdateCheckOptions = {},
): Promise<SystemUpdateCheckData> {
  const force = opts.force === true;
  const nowMs = opts.nowMs ?? Date.now();
  const currentSemver = opts.currentSemver ?? APP_SEMVER;
  const currentVersion = formatDisplayVersion(currentSemver) ?? `V${APP_SEMVER}`;
  const repository = sanitizeRepository(opts.repository);
  const fetchFn = opts.fetchFn ?? globalThis.fetch;

  const existingRow = await db
    .select()
    .from(appSettings)
    .where(eq(appSettings.key, SYSTEM_UPDATE_SETTING_KEY))
    .get();
  const cachedDoc = parseCachedDoc(existingRow?.valueJson);

  if (
    !force &&
    cachedDoc &&
    cachedDoc.repository === repository &&
    cachedDoc.latestVersion !== null &&
    nowMs - cachedDoc.checkedAt >= 0 &&
    nowMs - cachedDoc.checkedAt < SYSTEM_UPDATE_CACHE_TTL_MS
  ) {
    return {
      currentVersion,
      latestVersion: cachedDoc.latestVersion,
      hasUpdate: isVersionNewer(cachedDoc.latestVersion, currentSemver),
      source: cachedDoc.source,
      repository,
      releaseUrl: cachedDoc.releaseUrl,
      releaseTitle: cachedDoc.releaseTitle,
      releaseNotes: cachedDoc.releaseNotes,
      publishedAt: cachedDoc.publishedAt,
      checkedAt: cachedDoc.checkedAt,
      cached: true,
      error: null,
    };
  }

  const releaseAttempt = await fetchFromGithubRelease(repository, currentSemver, fetchFn);
  let resolved = releaseAttempt.result;
  const reasons: string[] = [];
  if (!resolved && releaseAttempt.reason) {
    reasons.push(releaseAttempt.reason);
  }

  if (!resolved) {
    const pkgAttempt = await fetchFromGithubPackageJson(repository, currentSemver, fetchFn);
    if (pkgAttempt.result) {
      resolved = pkgAttempt.result;
    } else if (pkgAttempt.reason) {
      reasons.push(pkgAttempt.reason);
    }
  }

  if (resolved) {
    const docToSave: CachedSystemUpdateDoc = {
      repository,
      latestVersion: resolved.latestVersion,
      source: resolved.source,
      releaseUrl: resolved.releaseUrl,
      releaseTitle: resolved.releaseTitle,
      releaseNotes: resolved.releaseNotes,
      publishedAt: resolved.publishedAt,
      checkedAt: nowMs,
    };
    const valueJson = JSON.stringify(docToSave);
    await db
      .insert(appSettings)
      .values({
        key: SYSTEM_UPDATE_SETTING_KEY,
        valueJson,
        updatedAt: nowMs,
      })
      .onConflictDoUpdate({
        target: appSettings.key,
        set: { valueJson, updatedAt: nowMs },
      });

    return {
      currentVersion,
      latestVersion: resolved.latestVersion,
      hasUpdate: isVersionNewer(resolved.latestVersion, currentSemver),
      source: resolved.source,
      repository,
      releaseUrl: resolved.releaseUrl,
      releaseTitle: resolved.releaseTitle,
      releaseNotes: resolved.releaseNotes,
      publishedAt: resolved.publishedAt,
      checkedAt: nowMs,
      cached: false,
      error: null,
    };
  }

  const fallbackCached = cachedDoc && cachedDoc.repository === repository ? cachedDoc : null;
  const latestVersion = fallbackCached?.latestVersion ?? null;
  return {
    currentVersion,
    latestVersion,
    hasUpdate: isVersionNewer(latestVersion, currentSemver),
    source: fallbackCached?.source ?? null,
    repository,
    releaseUrl: fallbackCached?.releaseUrl ?? `https://github.com/${repository}`,
    releaseTitle: fallbackCached?.releaseTitle ?? null,
    releaseNotes: fallbackCached?.releaseNotes ?? null,
    publishedAt: fallbackCached?.publishedAt ?? null,
    checkedAt: fallbackCached?.checkedAt ?? null,
    cached: false,
    error: reasons.join('；') || '无法获取远程版本信息',
  };
}
