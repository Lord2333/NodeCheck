import { hasTopLevelProxiesKey, parseClashStream } from './clash-stream';
import { stripBom, type ParsedImportResult } from './normalize';
import { parseClashYamlBrowser, parseSingBoxJson } from './structured';
import { parseUriLines, tryDecodeBase64Subscription } from './uri';

export {
  buildEndpointKey,
  buildIdentityKey,
  classifyTransport,
  createParsedEndpoint,
  dedupeParsedEndpoints,
  inferIpProtocolHint,
  isValidHost,
  isValidIpv4,
  isValidIpv6,
  normalizeHost,
  normalizeProtocolHint,
  normalizeSni,
  parsePort,
  sanitizeNodeName,
  stripBom,
  type BuildEndpointInput,
  type IpProtocolHintInput,
  type IpProtocolHintResult,
  type ParseFormat,
  type ParsedEndpoint,
  type ParsedImportResult,
} from './normalize';

export {
  decodeBase64ToBytes,
  decodeBase64Utf8,
  decodeUtf8Bytes,
  parseManualEndpointLine,
  parseProxyUri,
  parseUriLines,
  tryDecodeBase64Subscription,
} from './uri';

export { hasTopLevelProxiesKey, parseClashStream } from './clash-stream';
export { looksLikeClashYaml, parseClashYamlBrowser, parseSingBoxJson } from './structured';

function emptyResult(): ParsedImportResult {
  return {
    nodes: [],
    strippedSecretCount: 0,
    warnings: [],
    format: 'unknown',
    duplicateCount: 0,
  };
}

/**
 * Full browser-side credential-free node parser.
 * Supports sing-box JSON, full safe YAML (with anchors/merge keys, rejecting custom tags),
 * Base64-encoded subscriptions (standard & URL-safe, with or without padding),
 * proxy URIs, and manual `host:port[:sni]` lines.
 */
export function parseNodeInputBrowser(rawText: string): ParsedImportResult {
  const clean = stripBom(rawText);
  if (clean.trim().length === 0) {
    return emptyResult();
  }

  const singBox = parseSingBoxJson(clean);
  if (singBox) {
    return singBox;
  }

  const yamlOutcome = parseClashYamlBrowser(clean);
  if (yamlOutcome.matched) {
    return yamlOutcome.result;
  }

  const decoded = tryDecodeBase64Subscription(clean);
  if (decoded !== null) {
    const decodedSingBox = parseSingBoxJson(decoded);
    if (decodedSingBox) {
      return decodedSingBox;
    }
    const decodedYaml = parseClashYamlBrowser(decoded);
    if (decodedYaml.matched) {
      return decodedYaml.result;
    }
    return parseUriLines(decoded, 'base64-uri-list');
  }

  return parseUriLines(clean, 'uri-list');
}

/**
 * Workers Free 10ms CPU-safe subscription parser.
 * NEVER invokes a full JS YAML parser on Clash files — uses the zero-allocation streaming
 * `proxies:` extractor instead, plus sing-box JSON, Base64 URI lists, and URI/manual lines.
 */
export function parseSubscriptionWorker(rawText: string): ParsedImportResult {
  const clean = stripBom(rawText);
  // Check leading non-whitespace without allocating a full trimmed copy on large inputs
  let firstIdx = 0;
  while (
    firstIdx < clean.length &&
    (clean[firstIdx] === ' ' ||
      clean[firstIdx] === '\t' ||
      clean[firstIdx] === '\r' ||
      clean[firstIdx] === '\n')
  ) {
    firstIdx += 1;
  }
  if (firstIdx >= clean.length) {
    return emptyResult();
  }

  if (clean[firstIdx] === '{') {
    const singBox = parseSingBoxJson(clean);
    if (singBox) {
      return singBox;
    }
  }

  if (hasTopLevelProxiesKey(clean)) {
    return parseClashStream(clean);
  }

  const decoded = tryDecodeBase64Subscription(clean);
  if (decoded !== null) {
    const decodedTrimStart = decoded.trimStart();
    if (decodedTrimStart.startsWith('{')) {
      const decodedSingBox = parseSingBoxJson(decoded);
      if (decodedSingBox) {
        return decodedSingBox;
      }
    }
    if (hasTopLevelProxiesKey(decoded)) {
      return parseClashStream(decoded);
    }
    return parseUriLines(decoded, 'base64-uri-list');
  }

  return parseUriLines(clean, 'uri-list');
}
