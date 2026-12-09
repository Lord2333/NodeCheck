import {
  createParsedEndpoint,
  dedupeParsedEndpoints,
  stripBom,
  type ParsedEndpoint,
  type ParsedImportResult,
} from './normalize';

const BASE64_TABLE = new Int8Array(128).fill(-1);
{
  const standard = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  for (let i = 0; i < standard.length; i += 1) {
    BASE64_TABLE[standard.charCodeAt(i)] = i;
  }
  // URL-safe alphabet equivalents
  BASE64_TABLE['-'.charCodeAt(0)] = 62;
  BASE64_TABLE['_'.charCodeAt(0)] = 63;
}

const SECRET_QUERY_KEYS = new Set([
  'password',
  'passwd',
  'pwd',
  'auth',
  'obfs-password',
  'token',
  'uuid',
  'privatekey',
  'private-key',
  'private_key',
  'presharedkey',
  'preshared-key',
  'preshared_key',
  'psk',
  'secret',
  'secretkey',
  'pbk',
  'sid',
  'key',
]);

const SUPPORTED_GENERIC_SCHEMES = new Set([
  'vless',
  'trojan',
  'trojan-go',
  'hysteria2',
  'hy2',
  'hysteria',
  'hy',
  'tuic',
  'wg',
  'wireguard',
  'socks',
  'socks5',
]);

export function decodeBase64ToBytes(raw: string): Uint8Array | null {
  const cleaned = raw.replace(/[\r\n\t ]+/g, '');
  if (cleaned.length === 0) {
    return null;
  }

  let end = cleaned.length;
  let padCount = 0;
  while (end > 0 && cleaned.charCodeAt(end - 1) === 61 /* '=' */) {
    end -= 1;
    padCount += 1;
  }
  if (padCount > 2) {
    return null;
  }
  // If padding is present, total length must be a multiple of 4
  if (padCount > 0 && cleaned.length % 4 !== 0) {
    return null;
  }

  const dataLen = end;
  const rem = dataLen % 4;
  if (rem === 1) {
    return null;
  }

  const outLen = Math.floor(dataLen / 4) * 3 + (rem === 2 ? 1 : rem === 3 ? 2 : 0);
  const out = new Uint8Array(outLen);
  let outIdx = 0;

  let i = 0;
  const fullChunksEnd = dataLen - rem;
  while (i < fullChunksEnd) {
    const c0 = cleaned.charCodeAt(i);
    const c1 = cleaned.charCodeAt(i + 1);
    const c2 = cleaned.charCodeAt(i + 2);
    const c3 = cleaned.charCodeAt(i + 3);
    if (c0 >= 128 || c1 >= 128 || c2 >= 128 || c3 >= 128) {
      return null;
    }
    const v0 = BASE64_TABLE[c0]!;
    const v1 = BASE64_TABLE[c1]!;
    const v2 = BASE64_TABLE[c2]!;
    const v3 = BASE64_TABLE[c3]!;
    if ((v0 | v1 | v2 | v3) < 0) {
      return null;
    }
    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[outIdx++] = (triple >> 16) & 0xff;
    out[outIdx++] = (triple >> 8) & 0xff;
    out[outIdx++] = triple & 0xff;
    i += 4;
  }

  if (rem === 2) {
    const c0 = cleaned.charCodeAt(i);
    const c1 = cleaned.charCodeAt(i + 1);
    if (c0 >= 128 || c1 >= 128) return null;
    const v0 = BASE64_TABLE[c0]!;
    const v1 = BASE64_TABLE[c1]!;
    if ((v0 | v1) < 0) return null;
    out[outIdx++] = ((v0 << 2) | (v1 >> 4)) & 0xff;
  } else if (rem === 3) {
    const c0 = cleaned.charCodeAt(i);
    const c1 = cleaned.charCodeAt(i + 1);
    const c2 = cleaned.charCodeAt(i + 2);
    if (c0 >= 128 || c1 >= 128 || c2 >= 128) return null;
    const v0 = BASE64_TABLE[c0]!;
    const v1 = BASE64_TABLE[c1]!;
    const v2 = BASE64_TABLE[c2]!;
    if ((v0 | v1 | v2) < 0) return null;
    out[outIdx++] = ((v0 << 2) | (v1 >> 4)) & 0xff;
    out[outIdx++] = (((v1 & 0x0f) << 4) | (v2 >> 2)) & 0xff;
  }

  return out;
}

export function decodeUtf8Bytes(bytes: Uint8Array, fatal = true): string | null {
  const parts: string[] = [];
  let buf: number[] = [];

  const flush = () => {
    if (buf.length > 0) {
      parts.push(String.fromCodePoint(...buf));
      buf = [];
    }
  };

  let i = 0;
  const len = bytes.length;
  while (i < len) {
    const b0 = bytes[i]!;
    if (b0 <= 0x7f) {
      buf.push(b0);
      i += 1;
    } else if (b0 >= 0xc2 && b0 <= 0xdf) {
      if (i + 1 >= len) {
        if (fatal) return null;
        buf.push(0xfffd);
        break;
      }
      const b1 = bytes[i + 1]!;
      if ((b1 & 0xc0) !== 0x80) {
        if (fatal) return null;
        buf.push(0xfffd);
        i += 1;
        continue;
      }
      buf.push(((b0 & 0x1f) << 6) | (b1 & 0x3f));
      i += 2;
    } else if (b0 >= 0xe0 && b0 <= 0xef) {
      if (i + 2 >= len) {
        if (fatal) return null;
        buf.push(0xfffd);
        break;
      }
      const b1 = bytes[i + 1]!;
      const b2 = bytes[i + 2]!;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) {
        if (fatal) return null;
        buf.push(0xfffd);
        i += 1;
        continue;
      }
      const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
      if (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff)) {
        if (fatal) return null;
        buf.push(0xfffd);
        i += 1;
        continue;
      }
      buf.push(cp);
      i += 3;
    } else if (b0 >= 0xf0 && b0 <= 0xf4) {
      if (i + 3 >= len) {
        if (fatal) return null;
        buf.push(0xfffd);
        break;
      }
      const b1 = bytes[i + 1]!;
      const b2 = bytes[i + 2]!;
      const b3 = bytes[i + 3]!;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) {
        if (fatal) return null;
        buf.push(0xfffd);
        i += 1;
        continue;
      }
      const cp =
        ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      if (cp < 0x10000 || cp > 0x10ffff) {
        if (fatal) return null;
        buf.push(0xfffd);
        i += 1;
        continue;
      }
      buf.push(cp);
      i += 4;
    } else {
      if (fatal) return null;
      buf.push(0xfffd);
      i += 1;
    }

    if (buf.length >= 4096) {
      flush();
    }
  }

  flush();
  return parts.join('');
}

export function decodeBase64Utf8(raw: string, fatal = true): string | null {
  const bytes = decodeBase64ToBytes(raw);
  if (!bytes) {
    return null;
  }
  return decodeUtf8Bytes(bytes, fatal);
}

function tryDecodeUriComponent(raw: string, plusAsSpace = false): string {
  const prepared = plusAsSpace ? raw.replace(/\+/g, ' ') : raw;
  try {
    return decodeURIComponent(prepared);
  } catch {
    return prepared;
  }
}

function parseQueryParams(queryStr: string): Map<string, string> {
  const map = new Map<string, string>();
  if (!queryStr) {
    return map;
  }
  for (const part of queryStr.split('&')) {
    if (!part) continue;
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) {
      const k = tryDecodeUriComponent(part, true).trim().toLowerCase();
      if (k) map.set(k, '');
    } else {
      const k = tryDecodeUriComponent(part.slice(0, eqIdx), true).trim().toLowerCase();
      const v = tryDecodeUriComponent(part.slice(eqIdx + 1), true);
      if (k) map.set(k, v);
    }
  }
  return map;
}

function parseHostPort(hostPort: string): { host: string; port: string } | null {
  const trimmed = hostPort.trim();
  if (!trimmed) {
    return null;
  }
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx === -1 || trimmed[closeIdx + 1] !== ':') {
      return null;
    }
    const host = trimmed.slice(1, closeIdx);
    const port = trimmed.slice(closeIdx + 2);
    if (!host || !port) {
      return null;
    }
    return { host, port };
  }
  const colonIdx = trimmed.lastIndexOf(':');
  if (colonIdx <= 0 || colonIdx === trimmed.length - 1) {
    return null;
  }
  const host = trimmed.slice(0, colonIdx);
  const port = trimmed.slice(colonIdx + 1);
  if (host.includes(':') || host.includes('[') || host.includes(']')) {
    return null;
  }
  return { host, port };
}

interface SingleUriParseResult {
  endpoint: ParsedEndpoint | null;
  strippedSecrets: number;
  warning?: string;
}

function splitUriParts(rest: string): {
  authorityAndPath: string;
  queryStr: string;
  fragment: string | null;
} {
  let working = rest;
  let fragment: string | null = null;
  const hashIdx = working.indexOf('#');
  if (hashIdx !== -1) {
    fragment = tryDecodeUriComponent(working.slice(hashIdx + 1), false);
    working = working.slice(0, hashIdx);
  }
  let queryStr = '';
  const queryIdx = working.indexOf('?');
  if (queryIdx !== -1) {
    queryStr = working.slice(queryIdx + 1);
    working = working.slice(0, queryIdx);
  }
  return { authorityAndPath: working, queryStr, fragment };
}

function countQuerySecrets(params: Map<string, string>): number {
  let count = 0;
  for (const [key, value] of params.entries()) {
    if (SECRET_QUERY_KEYS.has(key) && value.length > 0) {
      count += 1;
    }
  }
  return count;
}

function parseShadowsocksUri(rest: string): SingleUriParseResult {
  const { authorityAndPath, queryStr, fragment } = splitUriParts(rest);
  const params = parseQueryParams(queryStr);
  let strippedSecrets = countQuerySecrets(params);

  let hostPortStr: string;
  const atIdx = authorityAndPath.lastIndexOf('@');
  if (atIdx !== -1) {
    // SIP002: base64(method:password)@host:port or method:password@host:port
    const userinfo = authorityAndPath.slice(0, atIdx);
    if (userinfo.length > 0) {
      strippedSecrets += 1;
    }
    const right = authorityAndPath.slice(atIdx + 1);
    const slashIdx = right.indexOf('/');
    hostPortStr = slashIdx === -1 ? right : right.slice(0, slashIdx);
  } else {
    // Legacy: ss://base64(method:password@host:port)#name
    const slashIdx = authorityAndPath.indexOf('/');
    const encoded = slashIdx === -1 ? authorityAndPath : authorityAndPath.slice(0, slashIdx);
    const decoded = decodeBase64Utf8(encoded, false);
    if (!decoded) {
      return {
        endpoint: null,
        strippedSecrets,
        warning: 'Skipped malformed ss URI: invalid Base64 payload',
      };
    }
    const decodedAtIdx = decoded.lastIndexOf('@');
    if (decodedAtIdx === -1) {
      return {
        endpoint: null,
        strippedSecrets,
        warning: 'Skipped malformed ss URI: missing endpoint host',
      };
    }
    if (decodedAtIdx > 0) {
      strippedSecrets += 1;
    }
    const decodedRight = decoded.slice(decodedAtIdx + 1);
    const decodedSlashIdx = decodedRight.indexOf('/');
    hostPortStr = decodedSlashIdx === -1 ? decodedRight : decodedRight.slice(0, decodedSlashIdx);
  }

  const parsedHp = parseHostPort(hostPortStr);
  if (!parsedHp) {
    return {
      endpoint: null,
      strippedSecrets,
      warning: 'Skipped malformed ss URI: invalid host or port',
    };
  }

  let sni = params.get('sni') || params.get('peer') || null;
  const pluginRaw = params.get('plugin');
  if (pluginRaw) {
    for (const opt of pluginRaw.split(';')) {
      const eqIdx = opt.indexOf('=');
      if (eqIdx === -1) continue;
      const optKey = opt.slice(0, eqIdx).trim().toLowerCase();
      const optVal = opt.slice(eqIdx + 1).trim();
      if (!optVal) continue;
      if (optKey === 'password' || optKey === 'auth' || optKey === 'key') {
        strippedSecrets += 1;
      } else if (!sni && (optKey === 'obfs-host' || optKey === 'host' || optKey === 'sni')) {
        sni = optVal;
      }
    }
  }

  const endpoint = createParsedEndpoint({
    name: fragment,
    host: parsedHp.host,
    port: parsedHp.port,
    sni,
    protocolHint: 'ss',
  });
  if (!endpoint) {
    return {
      endpoint: null,
      strippedSecrets,
      warning: 'Skipped malformed ss URI: invalid host or port',
    };
  }
  return { endpoint, strippedSecrets };
}

function parseSsrUri(rest: string): SingleUriParseResult {
  const decoded = decodeBase64Utf8(rest.trim(), false);
  if (!decoded) {
    return {
      endpoint: null,
      strippedSecrets: 0,
      warning: 'Skipped malformed ssr URI: invalid Base64 payload',
    };
  }
  const qIdx = decoded.indexOf('/?');
  const mainPart = qIdx === -1 ? decoded : decoded.slice(0, qIdx);
  const queryPart = qIdx === -1 ? '' : decoded.slice(qIdx + 2);

  // Format: host:port:protocol:method:obfs:base64(password) — take 5 trailing colons so IPv6 hosts work
  const segments = mainPart.split(':');
  if (segments.length < 6) {
    return {
      endpoint: null,
      strippedSecrets: 0,
      warning: 'Skipped malformed ssr URI: incomplete fields',
    };
  }
  const passB64 = segments[segments.length - 1] ?? '';
  const port = segments[segments.length - 5] ?? '';
  const host = segments.slice(0, segments.length - 5).join(':');
  const strippedSecrets = passB64.length > 0 ? 1 : 0;

  const params = parseQueryParams(queryPart);
  const remarksB64 = params.get('remarks');
  const name = remarksB64 ? decodeBase64Utf8(remarksB64, false) : null;
  const obfsParamB64 = params.get('obfsparam');
  const obfsParam = obfsParamB64 ? decodeBase64Utf8(obfsParamB64, false) : null;
  const sni = obfsParam ? (obfsParam.split(',')[0]?.trim() ?? null) : null;

  const endpoint = createParsedEndpoint({
    name,
    host,
    port,
    sni,
    protocolHint: 'ssr',
  });
  if (!endpoint) {
    return {
      endpoint: null,
      strippedSecrets,
      warning: 'Skipped malformed ssr URI: invalid host or port',
    };
  }
  return { endpoint, strippedSecrets };
}

function parseVmessUri(rest: string): SingleUriParseResult {
  const { authorityAndPath, queryStr, fragment } = splitUriParts(rest);
  // Standard V2RayN Base64 JSON format
  const decoded = decodeBase64Utf8(authorityAndPath.trim(), false);
  if (decoded && decoded.trim().startsWith('{')) {
    try {
      const obj = JSON.parse(decoded) as Record<string, unknown>;
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
        let strippedSecrets = 0;
        for (const secretKey of ['id', 'uuid', 'password', 'auth']) {
          const val = obj[secretKey];
          if (typeof val === 'string' && val.trim().length > 0) {
            strippedSecrets += 1;
          }
        }
        const host = typeof obj.add === 'string' ? obj.add : '';
        const port =
          typeof obj.port === 'number' || typeof obj.port === 'string' ? obj.port : '';
        const name = typeof obj.ps === 'string' ? obj.ps : fragment;
        const tlsEnabled =
          obj.tls === true ||
          (typeof obj.tls === 'string' &&
            ['tls', '1', 'true'].includes(obj.tls.trim().toLowerCase()));
        const explicitSni = typeof obj.sni === 'string' && obj.sni.trim() ? obj.sni : null;
        const headerHost = typeof obj.host === 'string' && obj.host.trim() ? obj.host : null;
        const sni = explicitSni ?? (tlsEnabled ? headerHost : null);
        const networkHint = typeof obj.net === 'string' ? obj.net : null;

        const endpoint = createParsedEndpoint({
          name,
          host,
          port,
          sni,
          protocolHint: 'vmess',
          networkHint,
        });
        if (!endpoint) {
          return {
            endpoint: null,
            strippedSecrets,
            warning: 'Skipped malformed vmess URI: invalid host or port',
          };
        }
        return { endpoint, strippedSecrets };
      }
    } catch {
      // Fall through to check URL-style vmess://
    }
  }

  // Fallback: URL-style vmess://uuid@host:port?...#name
  if (authorityAndPath.includes('@')) {
    return parseGenericProxyUri('vmess', rest);
  }

  // If neither Base64 JSON nor URL-style matched
  void queryStr;
  return {
    endpoint: null,
    strippedSecrets: 0,
    warning: 'Skipped malformed vmess URI: invalid payload',
  };
}

function parseGenericProxyUri(scheme: string, rest: string): SingleUriParseResult {
  const { authorityAndPath, queryStr, fragment } = splitUriParts(rest);
  const params = parseQueryParams(queryStr);
  let strippedSecrets = countQuerySecrets(params);

  let hostPortPath = authorityAndPath;
  const atIdx = authorityAndPath.lastIndexOf('@');
  if (atIdx !== -1) {
    const userinfo = authorityAndPath.slice(0, atIdx);
    if (userinfo.length > 0) {
      strippedSecrets += 1;
    }
    hostPortPath = authorityAndPath.slice(atIdx + 1);
  }

  const slashIdx = hostPortPath.indexOf('/');
  const hostPortStr = slashIdx === -1 ? hostPortPath : hostPortPath.slice(0, slashIdx);
  const parsedHp = parseHostPort(hostPortStr);
  if (!parsedHp) {
    return {
      endpoint: null,
      strippedSecrets,
      warning: `Skipped malformed ${scheme} URI: invalid host or port`,
    };
  }

  let effectivePort = parsedHp.port;
  if (
    (scheme === 'hysteria2' || scheme === 'hy2' || scheme === 'hysteria' || scheme === 'hy') &&
    (effectivePort.includes(',') || effectivePort.includes('-'))
  ) {
    effectivePort = effectivePort.split(/[,-]/, 1)[0] ?? effectivePort;
  }

  let sni: string | null = null;
  if (scheme !== 'wg' && scheme !== 'wireguard') {
    const explicitSni = params.get('sni') || params.get('peer') || null;
    if (explicitSni) {
      sni = explicitSni;
    } else if (scheme === 'trojan' || scheme === 'trojan-go') {
      sni = params.get('host') || null;
    } else if (scheme === 'vless' || scheme === 'vmess') {
      const security = (params.get('security') ?? params.get('tls') ?? '').toLowerCase();
      if (security === 'tls' || security === 'reality' || security === 'xtls' || security === '1') {
        sni = params.get('host') || null;
      }
    }
  }

  const networkHint = params.get('type') || params.get('net') || null;
  const endpoint = createParsedEndpoint({
    name: fragment,
    host: parsedHp.host,
    port: effectivePort,
    sni,
    protocolHint: scheme,
    networkHint,
  });

  if (!endpoint) {
    return {
      endpoint: null,
      strippedSecrets,
      warning: `Skipped malformed ${scheme} URI: invalid host or port`,
    };
  }

  return { endpoint, strippedSecrets };
}

const VALID_URI_SCHEME_RE = /^([a-z][a-z0-9+.-]{0,31}):\/\//i;

export function parseProxyUri(line: string): SingleUriParseResult {
  const trimmed = line.trim();
  const schemeMatch = VALID_URI_SCHEME_RE.exec(trimmed);
  if (!schemeMatch) {
    return { endpoint: null, strippedSecrets: 0 };
  }
  const scheme = schemeMatch[1]!.toLowerCase();
  const rest = trimmed.slice(schemeMatch[0].length);

  if (scheme === 'ss') {
    return parseShadowsocksUri(rest);
  }
  if (scheme === 'ssr') {
    return parseSsrUri(rest);
  }
  if (scheme === 'vmess') {
    return parseVmessUri(rest);
  }
  if (SUPPORTED_GENERIC_SCHEMES.has(scheme)) {
    return parseGenericProxyUri(scheme, rest);
  }

  return {
    endpoint: null,
    strippedSecrets: 0,
    warning: `Skipped unsupported URI scheme: ${scheme}`,
  };
}

export function parseManualEndpointLine(line: string): ParsedEndpoint | null {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) {
    return null;
  }

  let spec = trimmed;
  let name: string | null = null;
  const hashIdx = trimmed.indexOf('#');
  if (hashIdx !== -1) {
    spec = trimmed.slice(0, hashIdx).trim();
    name = tryDecodeUriComponent(trimmed.slice(hashIdx + 1).trim(), false) || null;
  }

  if (!spec || spec.includes('://') || /\s/.test(spec)) {
    return null;
  }

  if (spec.startsWith('[')) {
    const closeIdx = spec.indexOf(']');
    if (closeIdx === -1 || spec[closeIdx + 1] !== ':') {
      return null;
    }
    const host = spec.slice(1, closeIdx);
    const tail = spec.slice(closeIdx + 2);
    const tailParts = tail.split(':');
    if (tailParts.length !== 1 && tailParts.length !== 2) {
      return null;
    }
    return createParsedEndpoint({
      name,
      host,
      port: tailParts[0] ?? '',
      sni: tailParts[1] ?? null,
      protocolHint: 'manual',
    });
  }

  const parts = spec.split(':');
  if (parts.length !== 2 && parts.length !== 3) {
    return null;
  }
  const host = parts[0] ?? '';
  // Require a dot in non-bracketed manual host:port to avoid matching YAML `port:443` or prose
  if (!host.includes('.')) {
    return null;
  }
  return createParsedEndpoint({
    name,
    host,
    port: parts[1] ?? '',
    sni: parts[2] ?? null,
    protocolHint: 'manual',
  });
}

export function tryDecodeBase64Subscription(rawText: string): string | null {
  const trimmed = stripBom(rawText).trim();
  if (trimmed.length < 8) {
    return null;
  }
  if (trimmed.startsWith('{') || trimmed.includes('://')) {
    return null;
  }
  // Quick reject if it already looks like YAML key-value text
  if (/^[a-zA-Z0-9_-]+\s*:/.test(trimmed)) {
    return null;
  }
  const compact = trimmed.replace(/[\r\n\t ]+/g, '');
  if (compact.length < 8 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(compact)) {
    return null;
  }

  const decoded = decodeBase64Utf8(compact, true);
  if (!decoded) {
    return null;
  }
  const cleanDecoded = stripBom(decoded).trim();
  if (!cleanDecoded) {
    return null;
  }

  if (
    cleanDecoded.includes('://') ||
    cleanDecoded.startsWith('{') ||
    /(?:^|\n)proxies\s*:/.test(cleanDecoded)
  ) {
    return cleanDecoded;
  }

  // Also allow Base64-encoded lists of manual host:port lines (skipping leading comments)
  for (const rawLine of cleanDecoded.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('//')) {
      continue;
    }
    if (parseManualEndpointLine(line) !== null) {
      return cleanDecoded;
    }
    break;
  }

  return null;
}

export function parseUriLines(
  rawText: string,
  format: 'uri-list' | 'base64-uri-list' = 'uri-list',
): ParsedImportResult {
  const clean = stripBom(rawText);
  const endpoints: ParsedEndpoint[] = [];
  const warnings: string[] = [];
  let strippedSecretCount = 0;

  let pos = 0;
  const len = clean.length;
  while (pos < len) {
    let nl = clean.indexOf('\n', pos);
    if (nl === -1) nl = len;
    const rawLine = clean.slice(pos, nl);
    pos = nl + 1;

    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('//')) {
      continue;
    }

    if (VALID_URI_SCHEME_RE.test(line)) {
      const parsed = parseProxyUri(line);
      strippedSecretCount += parsed.strippedSecrets;
      if (parsed.endpoint) {
        endpoints.push(parsed.endpoint);
      } else if (parsed.warning) {
        warnings.push(parsed.warning);
      }
      continue;
    }

    const manual = parseManualEndpointLine(line);
    if (manual) {
      endpoints.push(manual);
    }
  }

  const { nodes, duplicateCount } = dedupeParsedEndpoints(endpoints);
  return {
    nodes,
    strippedSecretCount,
    warnings,
    format: nodes.length > 0 || warnings.length > 0 ? format : 'unknown',
    duplicateCount,
  };
}
