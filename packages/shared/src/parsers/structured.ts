import { JSON_SCHEMA, load, mergeTag, type Schema } from 'js-yaml';
import {
  createParsedEndpoint,
  dedupeParsedEndpoints,
  NON_NODE_PROXY_TYPES,
  stripBom,
  type ParsedEndpoint,
  type ParsedImportResult,
} from './normalize';

const SECRET_OBJECT_KEYS = new Set([
  'password',
  'passwd',
  'pwd',
  'uuid',
  'private_key',
  'private-key',
  'privatekey',
  'pre_shared_key',
  'preshared_key',
  'preshared-key',
  'presharedkey',
  'auth',
  'auth_str',
  'auth-str',
  'token',
  'obfs-password',
  'obfs_password',
  'psk',
  'secret',
  'username',
  'public_key',
  'public-key',
  'short_id',
  'short-id',
]);

let cachedSafeYamlSchema: Schema | null = null;

function getSafeBrowserYamlSchema(): Schema {
  if (!cachedSafeYamlSchema) {
    cachedSafeYamlSchema = JSON_SCHEMA.withTags(mergeTag);
  }
  return cachedSafeYamlSchema;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function ownProp(obj: Record<string, unknown>, key: string): unknown {
  return Object.hasOwn(obj, key) ? obj[key] : undefined;
}

function firstString(value: unknown): string | null {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      if (typeof item === 'string' && item.trim().length > 0) {
        return item.trim();
      }
    }
  }
  return null;
}

function countObjectSecrets(obj: Record<string, unknown>, depth = 0): number {
  if (depth > 4) {
    return 0;
  }
  let count = 0;
  for (const key of Object.keys(obj)) {
    const val = ownProp(obj, key);
    if (SECRET_OBJECT_KEYS.has(key.toLowerCase())) {
      if (typeof val === 'string' && val.trim().length > 0) {
        count += 1;
      } else if (typeof val === 'number') {
        count += 1;
      }
      continue;
    }
    if (isPlainRecord(val)) {
      count += countObjectSecrets(val, depth + 1);
    } else if (Array.isArray(val)) {
      for (const item of val) {
        if (isPlainRecord(item)) {
          count += countObjectSecrets(item, depth + 1);
        }
      }
    }
  }
  return count;
}

function extractNestedHost(obj: Record<string, unknown>, keys: readonly string[]): string | null {
  for (const k of keys) {
    const section = ownProp(obj, k);
    if (!isPlainRecord(section)) continue;
    const directHost = firstString(ownProp(section, 'Host') ?? ownProp(section, 'host'));
    if (directHost) return directHost;
    const headers = ownProp(section, 'headers');
    if (isPlainRecord(headers)) {
      const hdrHost = firstString(ownProp(headers, 'Host') ?? ownProp(headers, 'host'));
      if (hdrHost) return hdrHost;
    }
  }
  return null;
}

/**
 * Extracts allowlisted endpoints from sing-box JSON (`outbounds[]`).
 * Safe and fast in both browser and Cloudflare Worker runtimes.
 */
export function parseSingBoxJson(rawText: string): ParsedImportResult | null {
  const trimmed = stripBom(rawText).trim();
  if (!trimmed.startsWith('{')) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }

  if (!isPlainRecord(parsed) || !Array.isArray(ownProp(parsed, 'outbounds'))) {
    return null;
  }

  const outbounds = ownProp(parsed, 'outbounds') as unknown[];
  const endpoints: ParsedEndpoint[] = [];
  const warnings: string[] = [];
  let strippedSecretCount = 0;

  for (const entry of outbounds) {
    if (!isPlainRecord(entry)) continue;
    const type = firstString(ownProp(entry, 'type'))?.toLowerCase() ?? '';
    if (!type || NON_NODE_PROXY_TYPES.has(type)) {
      continue;
    }

    strippedSecretCount += countObjectSecrets(entry);

    let server = firstString(ownProp(entry, 'server'));
    let portRaw = ownProp(entry, 'server_port') ?? ownProp(entry, 'port');

    // sing-box 1.11+ wireguard peers[] fallback
    if ((!server || portRaw === undefined) && Array.isArray(ownProp(entry, 'peers'))) {
      const peers = ownProp(entry, 'peers') as unknown[];
      const firstPeer = peers[0];
      if (isPlainRecord(firstPeer)) {
        server = server ?? firstString(ownProp(firstPeer, 'server'));
        portRaw = portRaw ?? ownProp(firstPeer, 'server_port') ?? ownProp(firstPeer, 'port');
      }
    }

    if (!server || (typeof portRaw !== 'number' && typeof portRaw !== 'string')) {
      warnings.push(`Skipped sing-box ${type} outbound: missing server or port`);
      continue;
    }

    const tls = ownProp(entry, 'tls');
    const tlsSni = isPlainRecord(tls) ? firstString(ownProp(tls, 'server_name')) : null;
    const transport = ownProp(entry, 'transport');
    let transportType: string | null = null;
    let transportHost: string | null = null;
    if (isPlainRecord(transport)) {
      transportType = firstString(ownProp(transport, 'type'));
      transportHost = firstString(ownProp(transport, 'host'));
      if (!transportHost) {
        const headers = ownProp(transport, 'headers');
        if (isPlainRecord(headers)) {
          transportHost = firstString(ownProp(headers, 'Host') ?? ownProp(headers, 'host'));
        }
      }
    }

    const endpoint = createParsedEndpoint({
      name: firstString(ownProp(entry, 'tag')),
      host: server,
      port: portRaw,
      sni: tlsSni ?? transportHost,
      protocolHint: type,
      networkHint: transportType ?? firstString(ownProp(entry, 'network')),
    });

    if (endpoint) {
      endpoints.push(endpoint);
    } else {
      warnings.push(`Skipped sing-box ${type} outbound: invalid server or port`);
    }
  }

  const { nodes, duplicateCount } = dedupeParsedEndpoints(endpoints);
  return {
    nodes,
    strippedSecretCount,
    warnings,
    format: 'sing-box',
    duplicateCount,
  };
}

export interface BrowserYamlParseOutcome {
  matched: boolean;
  rejected: boolean;
  result: ParsedImportResult;
}

export function looksLikeClashYaml(rawText: string): boolean {
  const clean = stripBom(rawText);
  if (/(?:^|\n)(?:proxies|"proxies"|'proxies')\s*:/m.test(clean)) {
    return true;
  }
  // YAML sequence of proxy entries pasted directly without top-level `proxies:` key
  if (/^\s*-\s+(?:\{|\w[\w-]*\s*:)/m.test(clean) && /\bserver\s*:/.test(clean) && /\bport\s*:/.test(clean)) {
    return true;
  }
  return false;
}

function extractClashProxyRecord(
  entry: Record<string, unknown>,
  endpoints: ParsedEndpoint[],
  warnings: string[],
): number {
  const stripped = countObjectSecrets(entry);
  const type = firstString(ownProp(entry, 'type'))?.toLowerCase() ?? '';
  if (type && NON_NODE_PROXY_TYPES.has(type)) {
    return stripped;
  }

  const server = firstString(ownProp(entry, 'server'));
  const portRaw = ownProp(entry, 'port');
  if (!server || (typeof portRaw !== 'number' && typeof portRaw !== 'string')) {
    warnings.push('Skipped Clash proxy entry: missing server or port');
    return stripped;
  }

  const sni =
    firstString(ownProp(entry, 'sni')) ??
    firstString(ownProp(entry, 'servername')) ??
    extractNestedHost(entry, ['ws-opts', 'ws-headers', 'grpc-opts', 'h2-opts', 'http-opts']);

  const endpoint = createParsedEndpoint({
    name: firstString(ownProp(entry, 'name')),
    host: server,
    port: portRaw,
    sni,
    protocolHint: type || 'clash',
    networkHint: firstString(ownProp(entry, 'network')),
  });

  if (endpoint) {
    endpoints.push(endpoint);
  } else {
    warnings.push('Skipped Clash proxy entry: invalid server or port');
  }
  return stripped;
}

/**
 * Full safe YAML parser for browser-side local import ONLY.
 * Uses js-yaml JSON_SCHEMA + mergeTag with alias/depth limits, rejecting custom YAML tags
 * like `!!js/function` and never echoing raw YAML snippets (which may hold secrets) into warnings.
 */
export function parseClashYamlBrowser(rawText: string): BrowserYamlParseOutcome {
  if (!looksLikeClashYaml(rawText)) {
    return {
      matched: false,
      rejected: false,
      result: {
        nodes: [],
        strippedSecretCount: 0,
        warnings: [],
        format: 'unknown',
        duplicateCount: 0,
      },
    };
  }

  let doc: unknown;
  try {
    doc = load(stripBom(rawText), {
      schema: getSafeBrowserYamlSchema(),
      json: true,
      maxAliases: 256,
      maxDepth: 64,
      maxTotalMergeKeys: 5000,
    });
  } catch (err) {
    // NEVER embed err.message directly: js-yaml includes surrounding YAML lines that may contain secrets.
    const rawMsg = err instanceof Error ? err.message : '';
    let safeWarning = 'Failed to parse YAML input: invalid syntax';
    if (/unknown\s+(?:scalar|sequence|mapping)?\s*tag/i.test(rawMsg)) {
      safeWarning = 'Rejected YAML input: unsupported or custom YAML tag is not allowed';
    } else if (/alias|merge/i.test(rawMsg)) {
      safeWarning = 'Rejected YAML input: alias or merge complexity limit exceeded';
    } else if (/depth/i.test(rawMsg)) {
      safeWarning = 'Rejected YAML input: maximum nesting depth exceeded';
    }

    return {
      matched: true,
      rejected: true,
      result: {
        nodes: [],
        strippedSecretCount: 0,
        warnings: [safeWarning],
        format: 'clash-yaml',
        duplicateCount: 0,
      },
    };
  }

  let proxyList: unknown[] | null = null;
  if (isPlainRecord(doc) && Array.isArray(ownProp(doc, 'proxies'))) {
    proxyList = ownProp(doc, 'proxies') as unknown[];
  } else if (Array.isArray(doc)) {
    proxyList = doc;
  }

  if (!proxyList) {
    return {
      matched: false,
      rejected: false,
      result: {
        nodes: [],
        strippedSecretCount: 0,
        warnings: [],
        format: 'unknown',
        duplicateCount: 0,
      },
    };
  }

  const endpoints: ParsedEndpoint[] = [];
  const warnings: string[] = [];
  let strippedSecretCount = 0;

  for (const item of proxyList) {
    if (!isPlainRecord(item)) continue;
    strippedSecretCount += extractClashProxyRecord(item, endpoints, warnings);
  }

  const { nodes, duplicateCount } = dedupeParsedEndpoints(endpoints);
  return {
    matched: true,
    rejected: false,
    result: {
      nodes,
      strippedSecretCount,
      warnings,
      format: 'clash-yaml',
      duplicateCount,
    },
  };
}
