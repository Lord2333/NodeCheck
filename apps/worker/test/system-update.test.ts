import { DEFAULT_UPDATE_REPOSITORY } from '@nodecheck/shared';
import { env } from 'cloudflare:workers';
import { eq } from 'drizzle-orm';
import { beforeEach, describe, expect, it } from 'vitest';
import { createDb } from '../src/db/client';
import { appSettings } from '../src/db/schema';
import {
  SYSTEM_UPDATE_CACHE_TTL_MS,
  SYSTEM_UPDATE_SETTING_KEY,
  getSystemUpdateStatus,
} from '../src/system/update-check';
import { applyInitialMigration } from './helpers/migrate';

describe('system update checker (GitHub Releases + main/package.json fallback + D1 cache)', () => {
  beforeEach(async () => {
    await applyInitialMigration(env.DB);
    await env.DB.prepare('DELETE FROM app_settings').run();
  });

  it('fetches GitHub latest release, truncates release notes, persists D1 cache, and serves fresh cache hits without refetching', async () => {
    const db = createDb(env.DB);
    const t0 = Date.UTC(2026, 11, 10, 4, 0, 0);
    const longNotes = `${'A'.repeat(2100)} tail`;
    let fetchCount = 0;

    const mockFetch: typeof fetch = async (input) => {
      fetchCount += 1;
      const url = String(input);
      if (url === `https://api.github.com/repos/${DEFAULT_UPDATE_REPOSITORY}/releases/latest`) {
        return new Response(
          JSON.stringify({
            tag_name: 'v1.1.0',
            name: 'NodeCheck V1.1.0',
            html_url: `https://github.com/${DEFAULT_UPDATE_REPOSITORY}/releases/tag/v1.1.0`,
            body: longNotes,
            published_at: '2026-12-10T03:00:00Z',
            draft: false,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('not found', { status: 404 });
    };

    const live = await getSystemUpdateStatus(db, {
      nowMs: t0,
      currentSemver: '1.0.2',
      fetchFn: mockFetch,
    });
    expect(fetchCount).toBe(1);
    expect(live).toMatchObject({
      currentVersion: 'V1.0.2',
      latestVersion: 'V1.1.0',
      hasUpdate: true,
      source: 'github_release',
      repository: DEFAULT_UPDATE_REPOSITORY,
      releaseUrl: `https://github.com/${DEFAULT_UPDATE_REPOSITORY}/releases/tag/v1.1.0`,
      releaseTitle: 'NodeCheck V1.1.0',
      publishedAt: '2026-12-10T03:00:00Z',
      checkedAt: t0,
      cached: false,
      error: null,
    });
    expect(live.releaseNotes?.length).toBeLessThanOrEqual(2000);
    expect(live.releaseNotes?.endsWith('…')).toBe(true);

    // Persisted in D1 app_settings
    const row = await db
      .select()
      .from(appSettings)
      .where(eq(appSettings.key, SYSTEM_UPDATE_SETTING_KEY))
      .get();
    expect(row).toBeDefined();

    // Within 6h TTL -> cache hit, 0 fetches
    const cachedHit = await getSystemUpdateStatus(db, {
      nowMs: t0 + SYSTEM_UPDATE_CACHE_TTL_MS - 1000,
      currentSemver: '1.0.2',
      fetchFn: mockFetch,
    });
    expect(fetchCount).toBe(1);
    expect(cachedHit.cached).toBe(true);
    expect(cachedHit.hasUpdate).toBe(true);
    expect(cachedHit.latestVersion).toBe('V1.1.0');

    // Past 6h TTL -> refetches
    const expiredRefresh = await getSystemUpdateStatus(db, {
      nowMs: t0 + SYSTEM_UPDATE_CACHE_TTL_MS + 1000,
      currentSemver: '1.0.2',
      fetchFn: mockFetch,
    });
    expect(fetchCount).toBe(2);
    expect(expiredRefresh.cached).toBe(false);

    // force: true bypasses fresh cache
    const forced = await getSystemUpdateStatus(db, {
      force: true,
      nowMs: t0 + SYSTEM_UPDATE_CACHE_TTL_MS + 2000,
      currentSemver: '1.0.2',
      fetchFn: mockFetch,
    });
    expect(fetchCount).toBe(3);
    expect(forced.cached).toBe(false);
  });

  it('recomputes hasUpdate dynamically against currentSemver even when serving a fresh D1 cache hit (post-upgrade safety)', async () => {
    const db = createDb(env.DB);
    const t0 = Date.UTC(2026, 11, 10, 4, 0, 0);
    let fetchCount = 0;

    const mockFetch: typeof fetch = async () => {
      fetchCount += 1;
      return new Response(
        JSON.stringify({
          tag_name: 'V1.0.2',
          name: 'V1.0.2',
          html_url: `https://github.com/${DEFAULT_UPDATE_REPOSITORY}/releases/tag/V1.0.2`,
          body: 'Release notes',
          published_at: '2026-12-10T01:00:00Z',
          draft: false,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    // Checked while running 1.0.1 -> caches latestVersion V1.0.2
    const beforeUpgrade = await getSystemUpdateStatus(db, {
      nowMs: t0,
      currentSemver: '1.0.1',
      fetchFn: mockFetch,
    });
    expect(beforeUpgrade.hasUpdate).toBe(true);
    expect(beforeUpgrade.latestVersion).toBe('V1.0.2');

    // After upgrading deployment to 1.0.2 within TTL -> MUST report hasUpdate=false!
    const afterUpgrade = await getSystemUpdateStatus(db, {
      nowMs: t0 + 60_000,
      currentSemver: '1.0.2',
      fetchFn: mockFetch,
    });
    expect(fetchCount).toBe(1);
    expect(afterUpgrade.cached).toBe(true);
    expect(afterUpgrade.currentVersion).toBe('V1.0.2');
    expect(afterUpgrade.latestVersion).toBe('V1.0.2');
    expect(afterUpgrade.hasUpdate).toBe(false);
  });

  it('falls back to main/package.json when Releases returns 404 or draft release', async () => {
    const db = createDb(env.DB);
    const t0 = Date.UTC(2026, 11, 10, 5, 0, 0);

    // Case 1: Releases 404 -> fallback to raw package.json
    const fetch404: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('/releases/latest')) {
        return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404 });
      }
      if (url === `https://raw.githubusercontent.com/${DEFAULT_UPDATE_REPOSITORY}/main/package.json`) {
        return new Response(JSON.stringify({ name: 'nodecheck', version: '1.0.5' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('unexpected', { status: 500 });
    };

    const res404 = await getSystemUpdateStatus(db, {
      nowMs: t0,
      currentSemver: '1.0.2',
      fetchFn: fetch404,
    });
    expect(res404).toMatchObject({
      currentVersion: 'V1.0.2',
      latestVersion: 'V1.0.5',
      hasUpdate: true,
      source: 'github_package_json',
      releaseUrl: `https://github.com/${DEFAULT_UPDATE_REPOSITORY}`,
      error: null,
    });

    // Case 2: Draft release -> ignored, falls back to package.json
    const fetchDraft: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('/releases/latest')) {
        return new Response(
          JSON.stringify({
            tag_name: 'v9.9.9',
            draft: true,
            html_url: `https://github.com/${DEFAULT_UPDATE_REPOSITORY}/releases/tag/v9.9.9`,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ version: '1.0.4' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const resDraft = await getSystemUpdateStatus(db, {
      force: true,
      nowMs: t0 + 1000,
      currentSemver: '1.0.2',
      fetchFn: fetchDraft,
    });
    expect(resDraft.source).toBe('github_package_json');
    expect(resDraft.latestVersion).toBe('V1.0.4');
    expect(resDraft.hasUpdate).toBe(true);
    expect(resDraft.error).toBeNull();
  });

  it('sanitizes unsafe html_url and degrades gracefully on upstream 403/network errors while preserving cached version', async () => {
    const db = createDb(env.DB);
    const t0 = Date.UTC(2026, 11, 10, 6, 0, 0);

    // Unsafe html_url -> replaced with safe github.com fallback
    const unsafeUrlFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          tag_name: 'v1.2.0',
          name: 'V1.2.0',
          html_url: 'javascript:alert(1)',
          body: '<script>alert(1)</script> safe text',
          draft: false,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );

    const sanitized = await getSystemUpdateStatus(db, {
      nowMs: t0,
      currentSemver: '1.0.2',
      fetchFn: unsafeUrlFetch,
    });
    expect(sanitized.releaseUrl).toBe(`https://github.com/${DEFAULT_UPDATE_REPOSITORY}/releases`);
    expect(sanitized.latestVersion).toBe('V1.2.0');

    // Upstream fails on forced refresh -> returns structured error and keeps cached V1.2.0
    const failingFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('/releases/latest')) {
        return new Response('rate limited', { status: 403 });
      }
      throw new Error('network timeout');
    };

    const degraded = await getSystemUpdateStatus(db, {
      force: true,
      nowMs: t0 + 10_000,
      currentSemver: '1.0.2',
      fetchFn: failingFetch,
    });
    expect(degraded.latestVersion).toBe('V1.2.0');
    expect(degraded.hasUpdate).toBe(true);
    expect(degraded.error).toBeTruthy();
    expect(degraded.cached).toBe(false);
  });
});
