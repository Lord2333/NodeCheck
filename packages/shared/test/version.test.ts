import { describe, expect, it } from 'vitest';
import {
  DEFAULT_UPDATE_REPOSITORY,
  SystemUpdateCheckDataSchema,
  UPDATE_REPOSITORY_RE,
  compareSemver,
  formatDisplayVersion,
  isVersionNewer,
  parseSemver,
} from '../src/index';

describe('shared semver & system update contract', () => {
  it('parses and formats V/v-prefixed and pre-release semver strings', () => {
    expect(parseSemver('v1.10.2')).toEqual({ major: 1, minor: 10, patch: 2, prerelease: [] });
    expect(parseSemver('V1.0.3-beta.2+build.9')).toEqual({
      major: 1,
      minor: 0,
      patch: 3,
      prerelease: ['beta', '2'],
    });
    expect(parseSemver('nightly')).toBeNull();
    expect(formatDisplayVersion('v1.0.3')).toBe('V1.0.3');
    expect(formatDisplayVersion('1.2.0-rc.1')).toBe('V1.2.0-rc.1');
    expect(formatDisplayVersion('not-a-version')).toBeNull();
  });

  it('compares multi-digit and pre-release versions accurately without false positives', () => {
    expect(compareSemver('v1.10.0', 'V1.2.9')).toBe(1);
    expect(compareSemver('1.0.2', 'V1.0.2')).toBe(0);
    expect(compareSemver('1.0.3-beta.1', '1.0.3')).toBe(-1);
    expect(compareSemver('1.0.3-rc.2', '1.0.3-rc.1')).toBe(1);
    expect(compareSemver('1.0.3-beta.10', '1.0.3-beta.2')).toBe(1);
    expect(isVersionNewer('v1.0.3', '1.0.2')).toBe(true);
    expect(isVersionNewer('V1.0.2', '1.0.2')).toBe(false);
    expect(isVersionNewer('1.0.1', '1.0.2')).toBe(false);
    expect(isVersionNewer('nightly', '1.0.2')).toBe(false);
    expect(isVersionNewer(null, '1.0.2')).toBe(false);
  });

  it('validates SystemUpdateCheckDataSchema and repository regex', () => {
    expect(DEFAULT_UPDATE_REPOSITORY).toBe('Lord2333/NodeCheck');
    expect(UPDATE_REPOSITORY_RE.test('Lord2333/NodeCheck')).toBe(true);
    expect(UPDATE_REPOSITORY_RE.test('https://github.com/Lord2333/NodeCheck')).toBe(false);
    expect(UPDATE_REPOSITORY_RE.test('../etc/passwd')).toBe(false);

    const parsed = SystemUpdateCheckDataSchema.parse({
      currentVersion: 'V1.0.2',
      latestVersion: 'V1.0.3',
      hasUpdate: true,
      source: 'github_release',
      repository: DEFAULT_UPDATE_REPOSITORY,
      releaseUrl: 'https://github.com/Lord2333/NodeCheck/releases/tag/v1.0.3',
      releaseTitle: 'V1.0.3',
      releaseNotes: 'Bug fixes',
      publishedAt: '2026-12-10T00:00:00Z',
      checkedAt: 1796877000000,
      cached: false,
      error: null,
    });
    expect(parsed.hasUpdate).toBe(true);
  });
});
