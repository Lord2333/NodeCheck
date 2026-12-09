import type {
  IpProtocol,
  IpProtocolSource,
  ProbeCapability,
  TransportFamily,
} from '../types/domain';

export interface ParsedEndpoint {
  name: string;
  host: string;
  port: number;
  sni: string | null;
  endpointKey: string;
  identityKey: string;
  transportFamily: TransportFamily;
  protocolHint: string | null;
  probeCapability: ProbeCapability;
  inferredIpProtocol: IpProtocol;
  tags?: string[];
  groupName?: string | null;
}

export interface IpProtocolHintInput {
  host: string;
  name?: string | null;
  tags?: readonly string[];
}

export interface IpProtocolHintResult {
  detectedIpProtocol: IpProtocol;
  ipProtocolSource: IpProtocolSource;
  heuristicHint: 'ipv4' | 'ipv6' | null;
}

export type ParseFormat =
  | 'sing-box'
  | 'clash-yaml'
  | 'clash-stream'
  | 'uri-list'
  | 'base64-uri-list'
  | 'mixed'
  | 'unknown';

export interface ParsedImportResult {
  nodes: ParsedEndpoint[];
  strippedSecretCount: number;
  warnings: string[];
  format: ParseFormat;
  duplicateCount: number;
  unsupportedComplexYaml?: boolean;
}

export interface BuildEndpointInput {
  name?: string | null;
  host: string;
  port: number | string;
  sni?: string | null;
  protocolHint?: string | null;
  networkHint?: string | null;
  transportFamily?: TransportFamily;
  tags?: string[];
  groupName?: string | null;
}

export const UDP_PROTOCOLS = new Set([
  'hysteria2',
  'hy2',
  'hysteria',
  'hy',
  'tuic',
  'wg',
  'wireguard',
  'quic',
]);

export const UDP_NETWORKS = new Set(['udp', 'quic', 'kcp']);

export const NON_NODE_PROXY_TYPES = new Set([
  'direct',
  'reject',
  'block',
  'dns',
  'selector',
  'select',
  'urltest',
  'url-test',
  'fallback',
  'load-balance',
  'relay',
  'compatible',
  'pass',
]);

const PROTOCOL_ALIASES: Record<string, string> = {
  hy2: 'hysteria2',
  hy: 'hysteria',
  wg: 'wireguard',
  shadowsocks: 'ss',
  shadowsocksr: 'ssr',
  'trojan-go': 'trojan',
  socks: 'socks5',
};

const MAX_NAME_LENGTH = 200;

export function stripBom(input: string): string {
  return input.startsWith('\uFEFF') ? input.slice(1) : input;
}

export function normalizeHost(rawHost: string): string {
  let host = rawHost.trim();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1).trim();
  }
  host = host.toLowerCase();
  if (host.endsWith('.')) {
    host = host.slice(0, -1);
  }
  return host;
}

export function isValidIpv4(host: string): boolean {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) {
    return false;
  }
  for (let i = 1; i <= 4; i += 1) {
    const part = match[i]!;
    if (part.length > 1 && part.startsWith('0')) {
      return false;
    }
    const octet = Number.parseInt(part, 10);
    if (octet < 0 || octet > 255) {
      return false;
    }
  }
  return true;
}

export function isValidIpv6(rawHost: string): boolean {
  let addr = rawHost;
  if (addr.startsWith('[') && addr.endsWith(']')) {
    addr = addr.slice(1, -1);
  }
  if (addr.length === 0 || addr.includes('%')) {
    return false;
  }

  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes('.')) {
    const ipv4Part = addr.slice(lastColon + 1);
    if (!isValidIpv4(ipv4Part)) {
      return false;
    }
    addr = `${addr.slice(0, lastColon + 1)}0:0`;
  }

  const parts = addr.split('::');
  if (parts.length > 2) {
    return false;
  }

  const countValidGroups = (segment: string): number | null => {
    if (segment === '') {
      return 0;
    }
    const tokens = segment.split(':');
    for (const token of tokens) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(token)) {
        return null;
      }
    }
    return tokens.length;
  };

  if (parts.length === 2) {
    const left = countValidGroups(parts[0] ?? '');
    const right = countValidGroups(parts[1] ?? '');
    return left !== null && right !== null && left + right < 8;
  }

  const total = countValidGroups(parts[0] ?? '');
  return total === 8;
}

export function isValidHost(normalizedHost: string): boolean {
  if (normalizedHost.length === 0 || normalizedHost.length > 253) {
    return false;
  }
  if (/[\x00-\x20\x7f/?#@[\]%\\,;"']/.test(normalizedHost)) {
    return false;
  }
  if (normalizedHost.includes(':')) {
    return isValidIpv6(normalizedHost);
  }
  if (
    normalizedHost.startsWith('.') ||
    normalizedHost.endsWith('.') ||
    normalizedHost.includes('..')
  ) {
    return false;
  }
  if (/^[0-9.]+$/.test(normalizedHost)) {
    return isValidIpv4(normalizedHost);
  }
  const labels = normalizedHost.split('.');
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) {
      return false;
    }
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      return false;
    }
  }
  return true;
}

export function normalizeSni(rawSni: string | null | undefined): string | null {
  if (typeof rawSni !== 'string') {
    return null;
  }
  const normalized = normalizeHost(rawSni);
  if (normalized.length === 0 || !isValidHost(normalized)) {
    return null;
  }
  return normalized;
}

export function parsePort(rawPort: number | string | null | undefined): number | null {
  if (typeof rawPort === 'number') {
    return Number.isInteger(rawPort) && rawPort >= 1 && rawPort <= 65535 ? rawPort : null;
  }
  if (typeof rawPort === 'string') {
    const trimmed = rawPort.trim();
    if (!/^\d{1,5}$/.test(trimmed)) {
      return null;
    }
    const parsed = Number.parseInt(trimmed, 10);
    return parsed >= 1 && parsed <= 65535 ? parsed : null;
  }
  return null;
}

export function buildEndpointKey(host: string, port: number): string {
  return `${normalizeHost(host)}:${port}`;
}

export function buildIdentityKey(
  host: string,
  port: number,
  sni: string | null | undefined,
  transportFamily: TransportFamily,
): string {
  const endpointKey = buildEndpointKey(host, port);
  const normalizedSni = normalizeSni(sni) ?? '';
  return `${endpointKey}|${normalizedSni}|${transportFamily}`;
}

export function normalizeProtocolHint(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') {
    return null;
  }
  const lower = raw.trim().toLowerCase();
  if (lower.length === 0) {
    return null;
  }
  return PROTOCOL_ALIASES[lower] ?? lower;
}

export function classifyTransport(
  protocolHint: string | null,
  networkHint?: string | null,
  explicitFamily?: TransportFamily,
): { transportFamily: TransportFamily; probeCapability: ProbeCapability } {
  const normalizedNetwork = networkHint?.trim().toLowerCase() ?? '';
  if (
    explicitFamily === 'udp' ||
    (protocolHint !== null && UDP_PROTOCOLS.has(protocolHint)) ||
    (normalizedNetwork.length > 0 && UDP_NETWORKS.has(normalizedNetwork))
  ) {
    return {
      transportFamily: 'udp',
      probeCapability: 'udp_unsupported',
    };
  }
  return {
    transportFamily: 'tcp',
    probeCapability: 'tcp_supported',
  };
}

export function sanitizeNodeName(raw: string | null | undefined, fallback: string): string {
  if (typeof raw !== 'string') {
    return fallback;
  }
  const cleaned = raw.replace(/[\x00-\x1f\x7f]+/g, ' ').trim();
  if (cleaned.length === 0) {
    return fallback;
  }
  return cleaned.length > MAX_NAME_LENGTH ? cleaned.slice(0, MAX_NAME_LENGTH) : cleaned;
}

const NAME_OR_TAG_V6_RE = /(?:^|[\s\-_[\]()【】./|])(?:ip)?v6(?:$|[\s\-_[\]()【】./|])/i;
const NAME_OR_TAG_V4_RE = /(?:^|[\s\-_[\]()【】./|])(?:ip)?v4(?:$|[\s\-_[\]()【】./|])/i;
const DOMAIN_FIRST_LABEL_V6_RE = /^(?:ip)?v6(?:\d*$|[.\-_])/i;
const DOMAIN_FIRST_LABEL_V4_RE = /^(?:ip)?v4(?:\d*$|[.\-_])/i;

/**
 * Layer 1 (literal IP) + Layer 3 (word-boundary name/tag/domain-prefix) IP protocol hint.
 * Strictly avoids false positives on identifiers like `dev6`, `srv60`, `v6test`, `dev4`, `srv40`.
 */
export function inferIpProtocolHint(input: IpProtocolHintInput): IpProtocolHintResult {
  const host = normalizeHost(input.host);
  if (isValidIpv6(host)) {
    return {
      detectedIpProtocol: 'ipv6',
      ipProtocolSource: 'literal',
      heuristicHint: null,
    };
  }
  if (isValidIpv4(host)) {
    return {
      detectedIpProtocol: 'ipv4',
      ipProtocolSource: 'literal',
      heuristicHint: null,
    };
  }

  const firstLabel = host.split('.')[0] ?? '';
  const texts: string[] = [];
  if (typeof input.name === 'string' && input.name.trim().length > 0) {
    texts.push(input.name);
  }
  if (input.tags) {
    for (const tag of input.tags) {
      if (tag.trim().length > 0) {
        texts.push(tag);
      }
    }
  }

  const hasV6 =
    (firstLabel.length > 0 &&
      (DOMAIN_FIRST_LABEL_V6_RE.test(firstLabel) || NAME_OR_TAG_V6_RE.test(firstLabel))) ||
    texts.some((t) => NAME_OR_TAG_V6_RE.test(t));

  const hasV4 =
    (firstLabel.length > 0 &&
      (DOMAIN_FIRST_LABEL_V4_RE.test(firstLabel) || NAME_OR_TAG_V4_RE.test(firstLabel))) ||
    texts.some((t) => NAME_OR_TAG_V4_RE.test(t));

  if (hasV6 && !hasV4) {
    return {
      detectedIpProtocol: 'ipv6',
      ipProtocolSource: 'heuristic_v6',
      heuristicHint: 'ipv6',
    };
  }
  if (hasV4 && !hasV6) {
    return {
      detectedIpProtocol: 'ipv4',
      ipProtocolSource: 'heuristic_v4',
      heuristicHint: 'ipv4',
    };
  }

  return {
    detectedIpProtocol: 'unknown',
    ipProtocolSource: 'unknown',
    heuristicHint: null,
  };
}

export function createParsedEndpoint(input: BuildEndpointInput): ParsedEndpoint | null {
  const host = normalizeHost(input.host);
  if (!isValidHost(host)) {
    return null;
  }
  const port = parsePort(input.port);
  if (port === null) {
    return null;
  }

  const protocolHint = normalizeProtocolHint(input.protocolHint);
  if (protocolHint !== null && NON_NODE_PROXY_TYPES.has(protocolHint)) {
    return null;
  }

  const sni = protocolHint === 'wireguard' ? null : normalizeSni(input.sni);
  const { transportFamily, probeCapability } = classifyTransport(
    protocolHint,
    input.networkHint,
    input.transportFamily,
  );

  const endpointKey = `${host}:${port}`;
  const identityKey = `${endpointKey}|${sni ?? ''}|${transportFamily}`;
  const name = sanitizeNodeName(input.name, endpointKey);
  const cleanTags =
    input.tags && input.tags.length > 0
      ? [...new Set(input.tags.map((t) => t.trim()).filter((t) => t.length > 0))]
      : [];
  const { detectedIpProtocol: inferredIpProtocol } = inferIpProtocolHint({
    host,
    name,
    tags: cleanTags,
  });

  const endpoint: ParsedEndpoint = {
    name,
    host,
    port,
    sni,
    endpointKey,
    identityKey,
    transportFamily,
    protocolHint,
    probeCapability,
    inferredIpProtocol,
  };

  if (cleanTags.length > 0) {
    endpoint.tags = cleanTags;
  }

  if (input.groupName !== undefined) {
    endpoint.groupName = input.groupName ? input.groupName.trim() || null : null;
  }

  return endpoint;
}

export function dedupeParsedEndpoints(endpoints: ParsedEndpoint[]): {
  nodes: ParsedEndpoint[];
  duplicateCount: number;
} {
  const seen = new Set<string>();
  const nodes: ParsedEndpoint[] = [];
  let duplicateCount = 0;

  for (const endpoint of endpoints) {
    if (seen.has(endpoint.identityKey)) {
      duplicateCount += 1;
      continue;
    }
    seen.add(endpoint.identityKey);
    nodes.push(endpoint);
  }

  return { nodes, duplicateCount };
}
