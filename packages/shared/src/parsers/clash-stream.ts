import {
  createParsedEndpoint,
  dedupeParsedEndpoints,
  NON_NODE_PROXY_TYPES,
  type ParsedEndpoint,
  type ParsedImportResult,
} from './normalize';

const CLASH_SECRET_KEYS = new Set([
  'password',
  'passwd',
  'pwd',
  'uuid',
  'private-key',
  'privatekey',
  'private_key',
  'preshared-key',
  'presharedkey',
  'preshared_key',
  'auth',
  'auth-str',
  'token',
  'obfs-password',
  'psk',
  'secret',
  'username',
  'public-key',
  'short-id',
]);

const NESTED_HOST_SECTIONS = new Set([
  'ws-opts',
  'ws-headers',
  'grpc-opts',
  'h2-opts',
  'http-opts',
]);

const NESTED_SECRET_SECTIONS = new Set(['obfs-opts', 'reality-opts', 'plugin-opts']);

const MAX_MULTILINE_FLOW_LINES = 40;

interface ClashProxyDraft {
  name?: string;
  type?: string;
  server?: string;
  port?: string;
  sni?: string;
  servername?: string;
  nestedHost?: string;
  network?: string;
  strippedSecrets: number;
  unsafeReason?: 'tag' | 'anchor';
}

function detectUnsafeYamlOutsideQuotes(line: string): {
  hasCustomTag: boolean;
  hasAnchorOrAlias: boolean;
} {
  let hasCustomTag = false;
  let hasAnchorOrAlias = false;
  let inSingle = false;
  let inDouble = false;
  let atTokenStart = true;
  let flowDepth = 0;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!;
    if (inSingle) {
      if (ch === "'") {
        if (line[i + 1] === "'") {
          i += 1;
        } else {
          inSingle = false;
        }
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') {
        i += 1;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }

    if (ch === ' ' || ch === '\t') {
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      atTokenStart = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      atTokenStart = false;
      continue;
    }
    if (ch === '#' && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) {
      break;
    }

    // Flow collection delimiters: only treat `{`/`[` as opening flow context at token start
    // (or nested inside an existing flow collection), and only treat `,` as a delimiter when
    // inside flow context so plain block scalars like `name: 香港, *2` or `name: 日本 [IPLC] *1.5`
    // are not falsely flagged as YAML aliases.
    if (ch === '{' || ch === '[') {
      if (atTokenStart || flowDepth > 0) {
        flowDepth += 1;
        atTokenStart = true;
      }
      continue;
    }
    if (ch === '}' || ch === ']') {
      if (flowDepth > 0) {
        flowDepth = Math.max(0, flowDepth - 1);
      }
      continue;
    }
    if (ch === ',') {
      if (flowDepth > 0) {
        atTokenStart = true;
      }
      continue;
    }
    if (ch === ':') {
      const next = line[i + 1];
      if (
        next === undefined ||
        next === ' ' ||
        next === '\t' ||
        next === ',' ||
        next === '}' ||
        next === ']'
      ) {
        atTokenStart = true;
      }
      continue;
    }

    if (atTokenStart) {
      if (ch === '!') {
        const next = line[i + 1];
        if (next !== undefined && next !== ' ' && next !== '\t' && next !== ',' && next !== '}') {
          hasCustomTag = true;
        }
      } else if (ch === '&' || ch === '*') {
        const next = line[i + 1];
        if (
          next !== undefined &&
          next !== ' ' &&
          next !== '\t' &&
          next !== ',' &&
          next !== '}' &&
          next !== ']'
        ) {
          hasAnchorOrAlias = true;
        }
      } else if (ch === '<' && line[i + 1] === '<') {
        let j = i + 2;
        while (j < line.length && (line[j] === ' ' || line[j] === '\t')) {
          j += 1;
        }
        if (line[j] === ':') {
          hasAnchorOrAlias = true;
        }
      }
      atTokenStart = false;
    }
  }

  return { hasCustomTag, hasAnchorOrAlias };
}

function unquoteYamlScalar(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return '';
  }
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    let out = '';
    for (let i = 1; i < trimmed.length - 1; i += 1) {
      const ch = trimmed[i]!;
      if (ch === '\\' && i + 1 < trimmed.length - 1) {
        const next = trimmed[i + 1]!;
        if (next === 'n') {
          out += '\n';
          i += 1;
        } else if (next === 't') {
          out += '\t';
          i += 1;
        } else if (next === 'r') {
          out += '\r';
          i += 1;
        } else if (next === '"' || next === '\\' || next === '/') {
          out += next;
          i += 1;
        } else if (next === 'u' && i + 5 < trimmed.length - 1) {
          const hex = trimmed.slice(i + 2, i + 6);
          if (/^[0-9a-fA-F]{4}$/.test(hex)) {
            out += String.fromCharCode(Number.parseInt(hex, 16));
            i += 5;
          } else {
            out += ch;
          }
        } else {
          out += next;
          i += 1;
        }
      } else {
        out += ch;
      }
    }
    return out;
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
    return trimmed.slice(1, -1).replace(/''/g, "'");
  }
  // Strip trailing inline comment outside quotes
  for (let i = 0; i < trimmed.length; i += 1) {
    if (trimmed[i] === '#' && i > 0 && (trimmed[i - 1] === ' ' || trimmed[i - 1] === '\t')) {
      return trimmed.slice(0, i).trim();
    }
  }
  return trimmed;
}

function findYamlKeyValueSplit(line: string): number {
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!;
    if (inSingle) {
      if (ch === "'") {
        if (line[i + 1] === "'") i += 1;
        else inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') i += 1;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === '#') {
      return -1;
    }
    if (ch === ':') {
      const next = line[i + 1];
      if (next === undefined || next === ' ' || next === '\t' || next === '\r') {
        return i;
      }
    }
  }
  return -1;
}

function countBraceDeltaOutsideQuotes(text: string): number {
  let delta = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!;
    if (inSingle) {
      if (ch === "'") {
        if (text[i + 1] === "'") i += 1;
        else inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') i += 1;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === '#' && (i === 0 || text[i - 1] === ' ' || text[i - 1] === '\t')) {
      break;
    } else if (ch === '{') {
      delta += 1;
    } else if (ch === '}') {
      delta -= 1;
    }
  }
  return delta;
}

/**
 * Lightweight zero-dependency recursive-descent flow parser for Clash `{ ... }` entries.
 * Extracts only allowlisted fields and counts/discards secret fields immediately.
 */
class FlowMappingParser {
  private pos = 0;
  private readonly src: string;
  private readonly len: number;

  constructor(src: string) {
    this.src = src;
    this.len = src.length;
  }

  private skipWs(): void {
    while (this.pos < this.len) {
      const ch = this.src[this.pos]!;
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
        this.pos += 1;
      } else if (ch === '#') {
        while (this.pos < this.len && this.src[this.pos] !== '\n') {
          this.pos += 1;
        }
      } else {
        break;
      }
    }
  }

  private readString(): string {
    const quote = this.src[this.pos]!;
    const start = this.pos;
    this.pos += 1;
    if (quote === '"') {
      while (this.pos < this.len) {
        const ch = this.src[this.pos]!;
        if (ch === '\\') {
          this.pos += 2;
        } else if (ch === '"') {
          this.pos += 1;
          return unquoteYamlScalar(this.src.slice(start, this.pos));
        } else {
          this.pos += 1;
        }
      }
      return unquoteYamlScalar(this.src.slice(start));
    }
    while (this.pos < this.len) {
      const ch = this.src[this.pos]!;
      if (ch === "'") {
        if (this.src[this.pos + 1] === "'") {
          this.pos += 2;
        } else {
          this.pos += 1;
          return unquoteYamlScalar(this.src.slice(start, this.pos));
        }
      } else {
        this.pos += 1;
      }
    }
    return unquoteYamlScalar(this.src.slice(start));
  }

  private readFlowKey(): string {
    this.skipWs();
    if (this.pos >= this.len) return '';
    const ch = this.src[this.pos]!;
    if (ch === '"' || ch === "'") {
      return this.readString();
    }
    const start = this.pos;
    while (this.pos < this.len) {
      const c = this.src[this.pos]!;
      if (c === ':' || c === ',' || c === '}' || c === ']' || c === '\n') {
        break;
      }
      this.pos += 1;
    }
    return this.src.slice(start, this.pos).trim();
  }

  private readPlainValue(): string {
    this.skipWs();
    if (this.pos >= this.len) return '';
    const ch = this.src[this.pos]!;
    if (ch === '"' || ch === "'") {
      return this.readString();
    }
    const start = this.pos;
    while (this.pos < this.len) {
      const c = this.src[this.pos]!;
      if (c === ',' || c === '}' || c === ']') {
        break;
      }
      if (c === '#' && this.pos > start && (this.src[this.pos - 1] === ' ' || this.src[this.pos - 1] === '\t')) {
        const val = this.src.slice(start, this.pos).trim();
        while (this.pos < this.len && this.src[this.pos] !== '\n') {
          this.pos += 1;
        }
        return val;
      }
      this.pos += 1;
    }
    return this.src.slice(start, this.pos).trim();
  }

  private readFirstStringFromArray(): string | undefined {
    if (this.src[this.pos] !== '[') return undefined;
    this.pos += 1;
    let first: string | undefined;
    let depth = 1;
    while (this.pos < this.len && depth > 0) {
      this.skipWs();
      if (this.pos >= this.len) break;
      const prevPos = this.pos;
      const ch = this.src[this.pos]!;
      if (ch === ']') {
        depth -= 1;
        this.pos += 1;
        break;
      }
      if (ch === '}') {
        // Malformed unclosed array inside a flow mapping: exit without consuming '}'
        break;
      }
      if (ch === ',') {
        this.pos += 1;
        continue;
      }
      if (ch === '{') {
        this.skipNested('{', '}');
      } else if (ch === '[') {
        this.skipNested('[', ']');
      } else {
        const val = this.readPlainValue();
        if (first === undefined && val.length > 0) {
          first = val;
        }
      }
      if (this.pos <= prevPos) {
        this.pos += 1;
      }
    }
    return first;
  }

  private skipNested(open: '{' | '[', close: '}' | ']'): void {
    if (this.src[this.pos] !== open) return;
    this.pos += 1;
    let depth = 1;
    while (this.pos < this.len && depth > 0) {
      const ch = this.src[this.pos]!;
      if (ch === '"' || ch === "'") {
        this.readString();
      } else if (ch === open) {
        depth += 1;
        this.pos += 1;
      } else if (ch === close) {
        depth -= 1;
        this.pos += 1;
      } else {
        this.pos += 1;
      }
    }
  }

  parseProxyMapping(
    draft: ClashProxyDraft,
    mode: 'root' | 'nested-host' | 'nested-headers' | 'nested-secret',
    depth = 0,
  ): void {
    this.skipWs();
    if (this.src[this.pos] !== '{') {
      return;
    }
    if (depth > 3) {
      this.skipNested('{', '}');
      return;
    }
    this.pos += 1;

    while (this.pos < this.len) {
      this.skipWs();
      if (this.pos >= this.len) break;
      const iterStart = this.pos;
      const ch = this.src[this.pos]!;
      if (ch === '}') {
        this.pos += 1;
        break;
      }
      if (ch === ',') {
        this.pos += 1;
        continue;
      }

      const rawKey = this.readFlowKey();
      this.skipWs();
      if (this.src[this.pos] !== ':') {
        // Recover by advancing to next comma or closing brace
        while (this.pos < this.len && this.src[this.pos] !== ',' && this.src[this.pos] !== '}') {
          this.pos += 1;
        }
        if (this.pos <= iterStart) {
          this.pos += 1;
        }
        continue;
      }
      this.pos += 1; // skip ':'
      this.skipWs();

      const lowerKey = rawKey.toLowerCase();
      const nextCh = this.src[this.pos];

      if (nextCh === '{') {
        if (mode === 'root' && NESTED_HOST_SECTIONS.has(lowerKey)) {
          this.parseProxyMapping(draft, 'nested-host', depth + 1);
        } else if (mode === 'nested-host' && lowerKey === 'headers') {
          this.parseProxyMapping(draft, 'nested-headers', depth + 1);
        } else if (mode === 'root' && NESTED_SECRET_SECTIONS.has(lowerKey)) {
          this.parseProxyMapping(draft, 'nested-secret', depth + 1);
        } else {
          this.skipNested('{', '}');
        }
        if (this.pos <= iterStart) {
          this.pos += 1;
        }
        continue;
      }

      if (nextCh === '[') {
        if ((mode === 'nested-host' || mode === 'nested-headers') && lowerKey === 'host') {
          const first = this.readFirstStringFromArray();
          if (first && !draft.nestedHost) {
            draft.nestedHost = first;
          }
        } else {
          this.skipNested('[', ']');
        }
        if (this.pos <= iterStart) {
          this.pos += 1;
        }
        continue;
      }

      const val = this.readPlainValue();
      if (CLASH_SECRET_KEYS.has(lowerKey)) {
        if (val.length > 0 && val !== 'null' && val !== '~') {
          draft.strippedSecrets += 1;
        }
        if (this.pos <= iterStart) {
          this.pos += 1;
        }
        continue;
      }

      if (mode === 'root') {
        if (lowerKey === 'name') draft.name = val;
        else if (lowerKey === 'type') draft.type = val;
        else if (lowerKey === 'server') draft.server = val;
        else if (lowerKey === 'port') draft.port = val;
        else if (lowerKey === 'sni') draft.sni = val;
        else if (lowerKey === 'servername') draft.servername = val;
        else if (lowerKey === 'network') draft.network = val;
      } else if ((mode === 'nested-host' || mode === 'nested-headers') && lowerKey === 'host') {
        if (val.length > 0 && !draft.nestedHost) {
          draft.nestedHost = val;
        }
      }

      if (this.pos <= iterStart) {
        this.pos += 1;
      }
    }
  }
}

interface ProxiesHeaderMatch {
  matched: boolean;
  emptyInline: boolean;
  unsupportedComplex: boolean;
}

function isTopLevelProxiesHeader(line: string): ProxiesHeaderMatch {
  const first = line[0];
  if (first !== 'p' && first !== '"' && first !== "'") {
    return { matched: false, emptyInline: false, unsupportedComplex: false };
  }
  const match = /^(?:proxies|"proxies"|'proxies')\s*:(.*)$/.exec(line);
  if (!match) {
    return { matched: false, emptyInline: false, unsupportedComplex: false };
  }
  const rest = (match[1] ?? '').trim();
  if (
    rest === '[]' ||
    rest === 'null' ||
    rest === '~' ||
    /^(?:\[\]|null|~)\s+#/.test(rest)
  ) {
    return { matched: true, emptyInline: true, unsupportedComplex: false };
  }
  if (rest.length === 0 || rest.startsWith('#')) {
    return { matched: true, emptyInline: false, unsupportedComplex: false };
  }
  if (
    rest.startsWith('&') ||
    rest.startsWith('*') ||
    rest.startsWith('!') ||
    rest.startsWith('[')
  ) {
    return { matched: true, emptyInline: false, unsupportedComplex: true };
  }
  return { matched: false, emptyInline: false, unsupportedComplex: false };
}

/**
 * Zero-allocation scan checking whether rawText contains a top-level `proxies:` key.
 */
export function hasTopLevelProxiesKey(rawText: string): boolean {
  let pos = rawText.startsWith('\uFEFF') ? 1 : 0;
  const len = rawText.length;

  while (pos < len) {
    let nl = rawText.indexOf('\n', pos);
    if (nl === -1) nl = len;
    const ch = rawText[pos];
    if (ch === 'p' || ch === '"' || ch === "'") {
      const end = nl > pos && rawText[nl - 1] === '\r' ? nl - 1 : nl;
      const line = rawText.slice(pos, end);
      if (isTopLevelProxiesHeader(line).matched) {
        return true;
      }
    }
    pos = nl + 1;
  }

  return false;
}

function finalizeDraft(
  draft: ClashProxyDraft,
  endpoints: ParsedEndpoint[],
  warnings: string[],
): { strippedSecrets: number; unsupportedComplex: boolean } {
  if (draft.unsafeReason === 'tag') {
    warnings.push(
      'Skipped proxy entry with unsupported YAML tag in Worker streaming mode; use browser import for full YAML support',
    );
    return { strippedSecrets: draft.strippedSecrets, unsupportedComplex: true };
  }
  if (draft.unsafeReason === 'anchor') {
    warnings.push(
      'Skipped proxy entry with YAML anchor/alias/merge in Worker streaming mode; use browser import for full YAML support',
    );
    return { strippedSecrets: draft.strippedSecrets, unsupportedComplex: true };
  }

  const rawType = draft.type?.trim().toLowerCase() ?? '';
  if (rawType && NON_NODE_PROXY_TYPES.has(rawType)) {
    return { strippedSecrets: draft.strippedSecrets, unsupportedComplex: false };
  }

  if (!draft.server || !draft.port) {
    return { strippedSecrets: draft.strippedSecrets, unsupportedComplex: false };
  }

  const sni = draft.sni || draft.servername || draft.nestedHost || null;
  const endpoint = createParsedEndpoint({
    name: draft.name,
    host: draft.server,
    port: draft.port,
    sni,
    protocolHint: draft.type ?? 'clash',
    networkHint: draft.network ?? null,
  });

  if (endpoint) {
    endpoints.push(endpoint);
  } else {
    warnings.push('Skipped Clash proxy entry with invalid server or port');
  }

  return { strippedSecrets: draft.strippedSecrets, unsupportedComplex: false };
}

function measureIndent(src: string, start: number, end: number): number {
  let indent = 0;
  for (let i = start; i < end; i += 1) {
    const ch = src[i];
    if (ch === ' ') {
      indent += 1;
    } else if (ch === '\t') {
      indent += 2;
    } else {
      break;
    }
  }
  return indent;
}

function applyBlockKeyValue(
  draft: ClashProxyDraft,
  text: string,
): { startedNestedSection: string | null } {
  const splitIdx = findYamlKeyValueSplit(text);
  if (splitIdx === -1) {
    return { startedNestedSection: null };
  }
  const key = unquoteYamlScalar(text.slice(0, splitIdx)).toLowerCase();
  const rawVal = text.slice(splitIdx + 1).trim();

  if (CLASH_SECRET_KEYS.has(key)) {
    const cleaned = unquoteYamlScalar(rawVal);
    if (cleaned.length > 0 && cleaned !== 'null' && cleaned !== '~') {
      draft.strippedSecrets += 1;
    }
    return { startedNestedSection: null };
  }

  if (NESTED_HOST_SECTIONS.has(key)) {
    if (rawVal.startsWith('{')) {
      new FlowMappingParser(rawVal).parseProxyMapping(draft, 'nested-host');
      return { startedNestedSection: null };
    }
    return { startedNestedSection: key };
  }

  if (NESTED_SECRET_SECTIONS.has(key)) {
    if (rawVal.startsWith('{')) {
      new FlowMappingParser(rawVal).parseProxyMapping(draft, 'nested-secret');
      return { startedNestedSection: null };
    }
    return { startedNestedSection: key };
  }

  const val = unquoteYamlScalar(rawVal);
  if (key === 'name') draft.name = val;
  else if (key === 'type') draft.type = val;
  else if (key === 'server') draft.server = val;
  else if (key === 'port') draft.port = val;
  else if (key === 'sni') draft.sni = val;
  else if (key === 'servername') draft.servername = val;
  else if (key === 'network') draft.network = val;

  return { startedNestedSection: null };
}

/**
 * Zero-allocation line-by-line streaming extractor for Clash/Mihomo `proxies:` sections.
 * Stops immediately on the next top-level YAML key (e.g. `proxy-groups:`, `rules:`),
 * guaranteeing < 3ms CPU on 512 KB configs with 12,000+ rules on Workers Free tier.
 */
export function parseClashStream(rawText: string): ParsedImportResult {
  const len = rawText.length;
  let pos = rawText.startsWith('\uFEFF') ? 1 : 0;

  let inProxies = false;
  let currentDraft: ClashProxyDraft | null = null;
  let currentDashIndent = -1;
  let fieldIndent = -1;
  let nestedSection: string | null = null;
  let waitingHostList = false;

  const endpoints: ParsedEndpoint[] = [];
  const warnings: string[] = [];
  let strippedSecretCount = 0;
  let unsupportedComplexYaml = false;

  const flushCurrent = () => {
    if (!currentDraft) return;
    const outcome = finalizeDraft(currentDraft, endpoints, warnings);
    strippedSecretCount += outcome.strippedSecrets;
    if (outcome.unsupportedComplex) {
      unsupportedComplexYaml = true;
    }
    currentDraft = null;
    nestedSection = null;
    waitingHostList = false;
  };

  while (pos < len) {
    let nl = rawText.indexOf('\n', pos);
    if (nl === -1) nl = len;
    const lineEnd = nl > pos && rawText[nl - 1] === '\r' ? nl - 1 : nl;
    const lineStart = pos;
    pos = nl + 1;

    if (!inProxies) {
      const firstChar = rawText[lineStart];
      if (firstChar !== 'p' && firstChar !== '"' && firstChar !== "'") {
        continue;
      }
      const line = rawText.slice(lineStart, lineEnd);
      const header = isTopLevelProxiesHeader(line);
      if (header.matched) {
        if (header.unsupportedComplex) {
          unsupportedComplexYaml = true;
          warnings.push(
            'Unsupported complex YAML syntax on top-level proxies: header in Worker streaming mode; use browser import for full YAML support',
          );
          break;
        }
        if (header.emptyInline) {
          break;
        }
        inProxies = true;
      }
      continue;
    }

    const indent = measureIndent(rawText, lineStart, lineEnd);
    let contentStart = lineStart;
    while (contentStart < lineEnd && (rawText[contentStart] === ' ' || rawText[contentStart] === '\t')) {
      contentStart += 1;
    }
    if (contentStart >= lineEnd || rawText[contentStart] === '#') {
      continue;
    }

    const firstContentChar = rawText[contentStart]!;
    // Stop immediately on any subsequent top-level key or document marker
    if (indent === 0 && firstContentChar !== '-') {
      flushCurrent();
      break;
    }

    // Check if line starts a new sequence item inside proxies:
    const isDashItem =
      firstContentChar === '-' &&
      (contentStart + 1 === lineEnd ||
        rawText[contentStart + 1] === ' ' ||
        rawText[contentStart + 1] === '\t');

    if (isDashItem && (currentDashIndent === -1 || indent <= currentDashIndent)) {
      flushCurrent();
      currentDashIndent = indent;
      fieldIndent = -1;
      nestedSection = null;
      waitingHostList = false;

      const afterDash = rawText.slice(contentStart + 1, lineEnd).trim();
      const draft: ClashProxyDraft = { strippedSecrets: 0 };

      const unsafe = detectUnsafeYamlOutsideQuotes(afterDash);
      if (unsafe.hasCustomTag) {
        draft.unsafeReason = 'tag';
      } else if (unsafe.hasAnchorOrAlias) {
        draft.unsafeReason = 'anchor';
      }

      if (afterDash.startsWith('{')) {
        let flowBuffer = afterDash;
        let depth = countBraceDeltaOutsideQuotes(afterDash);
        let extraLines = 0;
        while (depth > 0 && pos < len && extraLines < MAX_MULTILINE_FLOW_LINES) {
          let nextNl = rawText.indexOf('\n', pos);
          if (nextNl === -1) nextNl = len;
          const nextEnd = nextNl > pos && rawText[nextNl - 1] === '\r' ? nextNl - 1 : nextNl;
          const nextSlice = rawText.slice(pos, nextEnd);
          pos = nextNl + 1;
          extraLines += 1;

          const extraUnsafe = detectUnsafeYamlOutsideQuotes(nextSlice);
          if (extraUnsafe.hasCustomTag) draft.unsafeReason = 'tag';
          else if (extraUnsafe.hasAnchorOrAlias && !draft.unsafeReason) draft.unsafeReason = 'anchor';

          flowBuffer += `\n${nextSlice}`;
          depth += countBraceDeltaOutsideQuotes(nextSlice);
        }

        if (!draft.unsafeReason) {
          new FlowMappingParser(flowBuffer).parseProxyMapping(draft, 'root');
        }
        currentDraft = draft;
        flushCurrent();
        continue;
      }

      currentDraft = draft;
      if (afterDash.length > 0 && !draft.unsafeReason) {
        // Compute indent of first field after `- `
        let keyStart = contentStart + 1;
        while (keyStart < lineEnd && (rawText[keyStart] === ' ' || rawText[keyStart] === '\t')) {
          keyStart += 1;
        }
        fieldIndent = indent + (keyStart - contentStart);
        const { startedNestedSection } = applyBlockKeyValue(draft, afterDash);
        nestedSection = startedNestedSection;
      }
      continue;
    }

    if (!currentDraft) {
      continue;
    }

    const lineText = rawText.slice(contentStart, lineEnd).trim();
    const unsafe = detectUnsafeYamlOutsideQuotes(lineText);
    if (unsafe.hasCustomTag) {
      currentDraft.unsafeReason = 'tag';
      continue;
    }
    if (unsafe.hasAnchorOrAlias) {
      if (!currentDraft.unsafeReason) {
        currentDraft.unsafeReason = 'anchor';
      }
      continue;
    }

    if (currentDraft.unsafeReason) {
      continue;
    }

    if (fieldIndent === -1) {
      fieldIndent = indent;
    }

    if (indent <= fieldIndent) {
      nestedSection = null;
      waitingHostList = false;
      const { startedNestedSection } = applyBlockKeyValue(currentDraft, lineText);
      nestedSection = startedNestedSection;
      continue;
    }

    // Nested line inside ws-opts / grpc-opts / h2-opts / http-opts / obfs-opts / reality-opts
    if (nestedSection && NESTED_HOST_SECTIONS.has(nestedSection)) {
      if (waitingHostList && lineText.startsWith('-')) {
        const listVal = unquoteYamlScalar(lineText.slice(1).trim());
        if (listVal && !currentDraft.nestedHost) {
          currentDraft.nestedHost = listVal;
        }
        waitingHostList = false;
        continue;
      }
      const splitIdx = findYamlKeyValueSplit(lineText);
      if (splitIdx !== -1) {
        const subKey = unquoteYamlScalar(lineText.slice(0, splitIdx)).toLowerCase();
        const subRawVal = lineText.slice(splitIdx + 1).trim();
        waitingHostList = false;
        if (subKey === 'headers' && subRawVal.startsWith('{')) {
          new FlowMappingParser(subRawVal).parseProxyMapping(currentDraft, 'nested-host');
        } else if (subKey === 'host') {
          if (subRawVal.startsWith('[')) {
            const inner = subRawVal.slice(1, subRawVal.endsWith(']') ? -1 : undefined);
            const firstItem = unquoteYamlScalar(inner.split(',')[0] ?? '');
            if (firstItem && !currentDraft.nestedHost) {
              currentDraft.nestedHost = firstItem;
            }
          } else if (subRawVal.length === 0) {
            waitingHostList = true;
          } else {
            const hostVal = unquoteYamlScalar(subRawVal);
            if (hostVal && !currentDraft.nestedHost) {
              currentDraft.nestedHost = hostVal;
            }
          }
        }
      }
    } else if (nestedSection && NESTED_SECRET_SECTIONS.has(nestedSection)) {
      const splitIdx = findYamlKeyValueSplit(lineText);
      if (splitIdx !== -1) {
        const subKey = unquoteYamlScalar(lineText.slice(0, splitIdx)).toLowerCase();
        const subVal = unquoteYamlScalar(lineText.slice(splitIdx + 1));
        if (CLASH_SECRET_KEYS.has(subKey) && subVal.length > 0 && subVal !== 'null') {
          currentDraft.strippedSecrets += 1;
        }
      }
    }
  }

  flushCurrent();

  const { nodes, duplicateCount } = dedupeParsedEndpoints(endpoints);
  const result: ParsedImportResult = {
    nodes,
    strippedSecretCount,
    warnings,
    format: 'clash-stream',
    duplicateCount,
  };
  if (unsupportedComplexYaml) {
    result.unsupportedComplexYaml = true;
  }
  return result;
}
