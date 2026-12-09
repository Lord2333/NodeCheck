import { describe, expect, it } from 'vitest';
import {
  buildEndpointKey,
  buildIdentityKey,
  inferIpProtocolHint,
  normalizeHost,
  parseNodeInputBrowser,
  parseSubscriptionWorker,
  type ParsedEndpoint,
} from '../src/index';

const ALLOWED_ENDPOINT_KEYS = new Set([
  'name',
  'host',
  'port',
  'sni',
  'endpointKey',
  'identityKey',
  'transportFamily',
  'protocolHint',
  'probeCapability',
  'inferredIpProtocol',
  'tags',
  'groupName',
]);

function encodeUtf8Bytes(input: string): Uint8Array {
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i += 1) {
    const code = input.codePointAt(i)!;
    if (code > 0xffff) {
      i += 1;
    }
    if (code <= 0x7f) {
      bytes.push(code);
    } else if (code <= 0x7ff) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code <= 0xffff) {
      bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    } else {
      bytes.push(
        0xf0 | (code >> 18),
        0x80 | ((code >> 12) & 0x3f),
        0x80 | ((code >> 6) & 0x3f),
        0x80 | (code & 0x3f),
      );
    }
  }
  return new Uint8Array(bytes);
}

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function toBase64(input: string, opts?: { urlSafe?: boolean; pad?: boolean }): string {
  const bytes = encodeUtf8Bytes(input);
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i]!;
    const b1 = bytes[i + 1];
    const b2 = bytes[i + 2];
    out += B64_ALPHABET[b0 >> 2];
    out += B64_ALPHABET[((b0 & 0x03) << 4) | ((b1 ?? 0) >> 4)];
    out += b1 === undefined ? '=' : B64_ALPHABET[((b1 & 0x0f) << 2) | ((b2 ?? 0) >> 6)];
    out += b2 === undefined ? '=' : B64_ALPHABET[b2 & 0x3f];
  }
  if (opts?.urlSafe) {
    out = out.replace(/\+/g, '-').replace(/\//g, '_');
  }
  if (opts?.pad === false) {
    out = out.replace(/=+$/, '');
  }
  return out;
}

function assertOnlyAllowedKeys(nodes: ParsedEndpoint[]): void {
  for (const node of nodes) {
    for (const key of Object.keys(node)) {
      expect(ALLOWED_ENDPOINT_KEYS.has(key), `unexpected non-allowlisted key: ${key}`).toBe(true);
    }
  }
}

describe('normalization helpers', () => {
  it('normalizes host, endpoint_key, and identity_key per spec', () => {
    expect(normalizeHost('  Example.COM.  ')).toBe('example.com');
    expect(normalizeHost('[2001:DB8::1]')).toBe('2001:db8::1');
    expect(normalizeHost(' [::1] ')).toBe('::1');

    expect(buildEndpointKey('[2001:DB8::1]', 443)).toBe('2001:db8::1:443');
    expect(buildEndpointKey('HK.Example.COM.', 8443)).toBe('hk.example.com:8443');

    expect(buildIdentityKey('[2001:DB8::1]', 443, 'WWW.Microsoft.COM.', 'tcp')).toBe(
      '2001:db8::1:443|www.microsoft.com|tcp',
    );
    expect(buildIdentityKey('hk.example.com', 443, null, 'tcp')).toBe('hk.example.com:443||tcp');
    expect(buildIdentityKey('hy.example.com', 443, 'bing.com', 'udp')).toBe(
      'hy.example.com:443|bing.com|udp',
    );
  });
});

describe('credential-free node parsers', () => {
  it('strips UUID/password from vless/trojan/ss/vmess, handles IPv6 and URL-safe Base64 without padding, and marks hy2 as udp_unsupported', () => {
    const lines = [
      'vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:443?security=reality&sni=www.microsoft.com#HK-V6',
      'trojan://supersecretpass@node1.example.com:8443?sni=cdn.example.com#JP-1',
      'hysteria2://mysecret@hy.example.com:443?sni=bing.com#US-HY2',
    ].join('\n');
    const urlSafeNoPad = toBase64(lines, { urlSafe: true, pad: false });
    const res = parseSubscriptionWorker(urlSafeNoPad);

    expect(res.nodes).toHaveLength(3);
    assertOnlyAllowedKeys(res.nodes);
    expect(res.strippedSecretCount).toBeGreaterThanOrEqual(3);
    expect(JSON.stringify(res)).not.toContain('11111111-2222');
    expect(JSON.stringify(res)).not.toContain('supersecretpass');
    expect(JSON.stringify(res)).not.toContain('mysecret');
    expect(res.nodes[0]).toMatchObject({
      name: 'HK-V6',
      host: '2001:db8::1',
      port: 443,
      sni: 'www.microsoft.com',
      endpointKey: '2001:db8::1:443',
      identityKey: '2001:db8::1:443|www.microsoft.com|tcp',
      transportFamily: 'tcp',
      probeCapability: 'tcp_supported',
    });
    expect(res.nodes[1]).toMatchObject({
      name: 'JP-1',
      host: 'node1.example.com',
      port: 8443,
      sni: 'cdn.example.com',
      probeCapability: 'tcp_supported',
    });
    expect(res.nodes[2]).toMatchObject({
      name: 'US-HY2',
      host: 'hy.example.com',
      port: 443,
      sni: 'bing.com',
      transportFamily: 'udp',
      probeCapability: 'udp_unsupported',
    });
  });

  it('decodes UTF-8 CJK and emoji node names safely without Latin-1 mojibake across Base64 and vmess JSON', () => {
    const vmessPayload = JSON.stringify({
      v: '2',
      ps: '东京-高速节点-🇯🇵',
      add: 'jp-vmess.example.com',
      port: '443',
      id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
      aid: '0',
      net: 'ws',
      tls: 'tls',
      sni: 'cdn.jp.example.com',
    });
    const vmessUri = `vmess://${toBase64(vmessPayload, { urlSafe: true, pad: false })}`;
    const vlessUri =
      'vless://secret-uuid-999@hk-cjk.example.com:443?security=tls&sni=hk.example.com#%E9%A6%99%E6%B8%AF-%E4%B8%93%E7%BA%BF01';
    const trojanUri = 'trojan://pw-cjk-secret@sg-cjk.example.com:443#新加坡-直连';

    const subBase64 = toBase64([vmessUri, vlessUri, trojanUri].join('\n'), {
      urlSafe: true,
      pad: false,
    });

    const res = parseSubscriptionWorker(subBase64);
    expect(res.nodes).toHaveLength(3);
    assertOnlyAllowedKeys(res.nodes);
    expect(res.nodes[0]).toMatchObject({
      name: '东京-高速节点-🇯🇵',
      host: 'jp-vmess.example.com',
      port: 443,
      sni: 'cdn.jp.example.com',
      protocolHint: 'vmess',
      probeCapability: 'tcp_supported',
    });
    expect(res.nodes[1]).toMatchObject({
      name: '香港-专线01',
      host: 'hk-cjk.example.com',
      port: 443,
      sni: 'hk.example.com',
      protocolHint: 'vless',
    });
    expect(res.nodes[2]).toMatchObject({
      name: '新加坡-直连',
      host: 'sg-cjk.example.com',
      port: 443,
      sni: null,
      identityKey: 'sg-cjk.example.com:443||tcp',
      protocolHint: 'trojan',
    });
    expect(JSON.stringify(res)).not.toContain('aaaaaaaa-bbbb');
    expect(JSON.stringify(res)).not.toContain('secret-uuid-999');
    expect(JSON.stringify(res)).not.toContain('pw-cjk-secret');
  });

  it('parses manual host:port[:sni], IPv6 [::1]:443, ss SIP002/legacy, trojan with @ in password, hy2, tuic, and wg/wireguard', () => {
    const ssSip002User = toBase64('aes-256-gcm:sip002-secret-pass', { urlSafe: true, pad: false });
    const ssLegacyBody = toBase64('chacha20-ietf-poly1305:legacy-ss-secret@ss-leg.example.com:8388', {
      urlSafe: false,
      pad: false,
    });

    const input = [
      '# comment line should be ignored',
      'manual1.example.com:443',
      'manual2.example.com.:8443:TLS.Manual.Example.COM.',
      '[::1]:443',
      '[2001:db8::2]:8443:v6-sni.example.com#IPv6-Manual',
      `ss://${ssSip002User}@ss-sip.example.com:443?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dobfs.example.com#SS-SIP002`,
      `ss://${ssLegacyBody}#SS-Legacy`,
      'trojan://p@ss-with-at@tr.example.com:443?sni=tr-sni.example.com#Trojan-At',
      'hy2://hy2-secret-auth@hy2.example.com:443?sni=hy2.sni.example.com&obfs-password=obfs-secret#HY2-Short',
      'tuic://tuic-uuid:tuic-pass-secret@tuic.example.com:8443?sni=tuic-sni.example.com#TUIC-1',
      'wg://wgPrivKey+With/Slash=@wg1.example.com:51820?presharedkey=wg-psk-secret#WG-1',
      'wireguard://wgPrivKey2@wg2.example.com:51820#WG-2',
    ].join('\n');

    const res = parseNodeInputBrowser(input);
    expect(res.nodes).toHaveLength(11);
    assertOnlyAllowedKeys(res.nodes);

    const byName = new Map(res.nodes.map((n) => [n.name, n]));
    expect(byName.get('manual1.example.com:443')).toMatchObject({
      host: 'manual1.example.com',
      port: 443,
      sni: null,
      identityKey: 'manual1.example.com:443||tcp',
      probeCapability: 'tcp_supported',
    });
    expect(byName.get('manual2.example.com:8443')).toMatchObject({
      host: 'manual2.example.com',
      port: 8443,
      sni: 'tls.manual.example.com',
      identityKey: 'manual2.example.com:8443|tls.manual.example.com|tcp',
    });
    expect(byName.get('::1:443')).toMatchObject({
      host: '::1',
      port: 443,
      sni: null,
      endpointKey: '::1:443',
      identityKey: '::1:443||tcp',
    });
    expect(byName.get('IPv6-Manual')).toMatchObject({
      host: '2001:db8::2',
      port: 8443,
      sni: 'v6-sni.example.com',
    });
    expect(byName.get('SS-SIP002')).toMatchObject({
      host: 'ss-sip.example.com',
      port: 443,
      sni: 'obfs.example.com',
      protocolHint: 'ss',
      probeCapability: 'tcp_supported',
    });
    expect(byName.get('SS-Legacy')).toMatchObject({
      host: 'ss-leg.example.com',
      port: 8388,
      sni: null,
      protocolHint: 'ss',
    });
    expect(byName.get('Trojan-At')).toMatchObject({
      host: 'tr.example.com',
      port: 443,
      sni: 'tr-sni.example.com',
      protocolHint: 'trojan',
    });
    expect(byName.get('HY2-Short')).toMatchObject({
      host: 'hy2.example.com',
      port: 443,
      sni: 'hy2.sni.example.com',
      transportFamily: 'udp',
      probeCapability: 'udp_unsupported',
    });
    expect(byName.get('TUIC-1')).toMatchObject({
      host: 'tuic.example.com',
      port: 8443,
      sni: 'tuic-sni.example.com',
      transportFamily: 'udp',
      probeCapability: 'udp_unsupported',
    });
    expect(byName.get('WG-1')).toMatchObject({
      host: 'wg1.example.com',
      port: 51820,
      sni: null,
      transportFamily: 'udp',
      probeCapability: 'udp_unsupported',
    });
    expect(byName.get('WG-2')).toMatchObject({
      host: 'wg2.example.com',
      port: 51820,
      transportFamily: 'udp',
      probeCapability: 'udp_unsupported',
    });

    const serialized = JSON.stringify(res);
    for (const secret of [
      'sip002-secret-pass',
      'legacy-ss-secret',
      'p@ss-with-at',
      'hy2-secret-auth',
      'obfs-secret',
      'tuic-uuid',
      'tuic-pass-secret',
      'wgPrivKey+With/Slash=',
      'wg-psk-secret',
      'wgPrivKey2',
    ]) {
      expect(serialized, `must not leak ${secret}`).not.toContain(secret);
    }
    expect(res.strippedSecretCount).toBeGreaterThanOrEqual(7);
  });

  it('deduplicates equivalent endpoints by identityKey and never leaks secrets on malformed lines', () => {
    const input = [
      'vless://uuid-leak-1@Example.COM.:443?sni=SNI.Example.COM#First',
      'trojan://pass-leak-2@example.com:443?sni=sni.example.com#Duplicate-Same-Identity',
      'vless://bad-secret-uuid@broken.example.com:99999#Invalid-Port',
      'trojan://malformed-secret-pass@:443#Missing-Host',
    ].join('\n');

    const res = parseSubscriptionWorker(input);
    expect(res.nodes).toHaveLength(1);
    expect(res.duplicateCount).toBe(1);
    expect(res.nodes[0]?.name).toBe('First');
    expect(res.warnings.length).toBeGreaterThanOrEqual(2);
    const serialized = JSON.stringify(res);
    expect(serialized).not.toContain('uuid-leak-1');
    expect(serialized).not.toContain('pass-leak-2');
    expect(serialized).not.toContain('bad-secret-uuid');
    expect(serialized).not.toContain('malformed-secret-pass');
  });

  it('extracts Clash proxies: in streaming mode while skipping huge rules: section without crashing', () => {
    const fakeRules = Array.from(
      { length: 12000 },
      (_, i) => `  - DOMAIN-SUFFIX,example${i}.com,PROXY`,
    ).join('\n');
    const clashYaml = `proxies:\n  - { name: "SG-1", type: trojan, server: sg.example.com, port: 443, password: "leak", sni: "sni.example.com" }\nrules:\n${fakeRules}\n`;
    const res = parseSubscriptionWorker(clashYaml);
    expect(res.nodes).toHaveLength(1);
    assertOnlyAllowedKeys(res.nodes);
    expect(res.nodes[0]).toMatchObject({
      name: 'SG-1',
      host: 'sg.example.com',
      port: 443,
      sni: 'sni.example.com',
      probeCapability: 'tcp_supported',
    });
    expect(res.strippedSecretCount).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(res)).not.toContain('leak');
  });

  it('extracts Clash inline flow and multi-line block proxies with ws-opts/grpc-opts Host, IPv6, and UDP tagging in streaming mode', () => {
    const clashYaml = [
      'mixed-port: 7890',
      'dns:',
      '  enable: true',
      'proxies:',
      '  - { name: "香港, inline:01", type: vmess, server: hk-ws.example.com, port: 443, uuid: "inline-uuid-secret", tls: true, network: ws, ws-opts: { path: "/ws", headers: { Host: "ws-inline.example.com" } } }',
      '  - name: "日本-Block-V6"',
      '    type: vless',
      '    server: "[2001:db8::10]"',
      '    port: 8443',
      '    uuid: block-uuid-secret',
      '    servername: reality.example.com',
      '  - name: GRPC-Block',
      '    type: trojan',
      '    server: grpc.example.com',
      '    port: 443',
      '    password: grpc-pass-secret',
      '    network: grpc',
      '    grpc-opts:',
      '      grpc-service-name: gun',
      '      host: grpc-host.example.com',
      '  - name: WS-Block',
      '    type: vmess',
      '    server: ws-block.example.com',
      '    port: 443',
      '    uuid: ws-block-secret',
      '    ws-opts:',
      '      path: /path',
      '      headers:',
      '        Host: ws-block-sni.example.com',
      '  - name: WG-Block',
      '    type: wireguard',
      '    server: wg-clash.example.com',
      '    port: 51820',
      '    private-key: wg-clash-privkey-secret',
      '  - { name: "HY2-Inline", type: hysteria2, server: 2001:db8::20, port: 443, password: "hy2-clash-secret", sni: "hy2-sni.example.com" }',
      'proxy-groups:',
      '  - name: PROXY',
      '    type: select',
      '    proxies:',
      '      - GRPC-Block',
      'rules:',
      '  - MATCH,PROXY',
    ].join('\n');

    const res = parseSubscriptionWorker(clashYaml);
    expect(res.nodes).toHaveLength(6);
    assertOnlyAllowedKeys(res.nodes);
    const byName = new Map(res.nodes.map((n) => [n.name, n]));

    expect(byName.get('香港, inline:01')).toMatchObject({
      host: 'hk-ws.example.com',
      port: 443,
      sni: 'ws-inline.example.com',
      probeCapability: 'tcp_supported',
    });
    expect(byName.get('日本-Block-V6')).toMatchObject({
      host: '2001:db8::10',
      port: 8443,
      sni: 'reality.example.com',
      probeCapability: 'tcp_supported',
    });
    expect(byName.get('GRPC-Block')).toMatchObject({
      host: 'grpc.example.com',
      port: 443,
      sni: 'grpc-host.example.com',
    });
    expect(byName.get('WS-Block')).toMatchObject({
      host: 'ws-block.example.com',
      port: 443,
      sni: 'ws-block-sni.example.com',
    });
    expect(byName.get('WG-Block')).toMatchObject({
      host: 'wg-clash.example.com',
      port: 51820,
      transportFamily: 'udp',
      probeCapability: 'udp_unsupported',
    });
    expect(byName.get('HY2-Inline')).toMatchObject({
      host: '2001:db8::20',
      port: 443,
      sni: 'hy2-sni.example.com',
      transportFamily: 'udp',
      probeCapability: 'udp_unsupported',
    });

    const serialized = JSON.stringify(res);
    for (const secret of [
      'inline-uuid-secret',
      'block-uuid-secret',
      'grpc-pass-secret',
      'ws-block-secret',
      'wg-clash-privkey-secret',
      'hy2-clash-secret',
    ]) {
      expect(serialized, `must not leak ${secret}`).not.toContain(secret);
    }
    expect(res.strippedSecretCount).toBeGreaterThanOrEqual(6);
  });

  it('warns and skips unsupported YAML custom tags and anchors/aliases in Worker streaming mode without leaking secrets', () => {
    const complexClash = [
      'defaults: &base',
      '  type: trojan',
      '  port: 443',
      'proxies:',
      '  - <<: *base',
      '    name: Anchor-Node',
      '    server: anchor.example.com',
      '    password: anchor-secret-pass',
      '  - name: !!js/function "function(){ return 1 }"',
      '    type: trojan',
      '    server: evil.example.com',
      '    port: 443',
      '    password: tag-secret-pass',
      '  - { name: "Good-Node", type: trojan, server: good.example.com, port: 443, password: "good-secret-pass", sni: "good.example.com" }',
    ].join('\n');

    const res = parseSubscriptionWorker(complexClash);
    expect(res.nodes).toHaveLength(1);
    expect(res.nodes[0]?.name).toBe('Good-Node');
    expect(res.unsupportedComplexYaml).toBe(true);
    expect(res.warnings.length).toBeGreaterThanOrEqual(2);
    const serialized = JSON.stringify(res);
    expect(serialized).not.toContain('anchor-secret-pass');
    expect(serialized).not.toContain('tag-secret-pass');
    expect(serialized).not.toContain('good-secret-pass');
  });

  it('parses sing-box JSON outbounds in both browser and Worker modes while stripping all secrets', () => {
    const singBox = JSON.stringify({
      outbounds: [
        { type: 'direct', tag: 'direct' },
        { type: 'block', tag: 'block' },
        { type: 'selector', tag: 'proxy', outbounds: ['HK-SB'] },
        {
          type: 'vless',
          tag: 'HK-SB',
          server: 'hk-sb.example.com',
          server_port: 443,
          uuid: 'sb-vless-uuid-secret',
          tls: { enabled: true, server_name: 'sb-sni.example.com' },
        },
        {
          type: 'hysteria2',
          tag: 'US-SB-HY2',
          server: '[2001:db8::99]',
          server_port: 8443,
          password: 'sb-hy2-pass-secret',
          obfs: { type: 'salamander', password: 'sb-obfs-secret' },
          tls: { enabled: true, server_name: 'hy2.sb.example.com' },
        },
        {
          type: 'wireguard',
          tag: 'WG-SB',
          server: 'wg-sb.example.com',
          server_port: 51820,
          private_key: 'sb-wg-private-key-secret',
          peer_public_key: 'pub',
        },
      ],
    });

    for (const fn of [parseNodeInputBrowser, parseSubscriptionWorker]) {
      const res = fn(singBox);
      expect(res.nodes).toHaveLength(3);
      assertOnlyAllowedKeys(res.nodes);
      expect(res.nodes[0]).toMatchObject({
        name: 'HK-SB',
        host: 'hk-sb.example.com',
        port: 443,
        sni: 'sb-sni.example.com',
        probeCapability: 'tcp_supported',
      });
      expect(res.nodes[1]).toMatchObject({
        name: 'US-SB-HY2',
        host: '2001:db8::99',
        port: 8443,
        sni: 'hy2.sb.example.com',
        transportFamily: 'udp',
        probeCapability: 'udp_unsupported',
      });
      expect(res.nodes[2]).toMatchObject({
        name: 'WG-SB',
        host: 'wg-sb.example.com',
        port: 51820,
        transportFamily: 'udp',
        probeCapability: 'udp_unsupported',
      });
      const serialized = JSON.stringify(res);
      expect(serialized).not.toContain('sb-vless-uuid-secret');
      expect(serialized).not.toContain('sb-hy2-pass-secret');
      expect(serialized).not.toContain('sb-obfs-secret');
      expect(serialized).not.toContain('sb-wg-private-key-secret');
      expect(res.strippedSecretCount).toBeGreaterThanOrEqual(3);
    }
  });

  it('supports YAML anchors/merge keys in browser mode and rejects custom YAML tags without leaking secrets', () => {
    const anchoredYaml = [
      'defaults: &base',
      '  type: trojan',
      '  port: 443',
      '  sni: shared-sni.example.com',
      'proxies:',
      '  - <<: *base',
      '    name: Browser-Anchor-HK',
      '    server: anchor-hk.example.com',
      '    password: browser-anchor-secret',
    ].join('\n');

    const ok = parseNodeInputBrowser(anchoredYaml);
    expect(ok.nodes).toHaveLength(1);
    assertOnlyAllowedKeys(ok.nodes);
    expect(ok.nodes[0]).toMatchObject({
      name: 'Browser-Anchor-HK',
      host: 'anchor-hk.example.com',
      port: 443,
      sni: 'shared-sni.example.com',
      probeCapability: 'tcp_supported',
    });
    expect(JSON.stringify(ok)).not.toContain('browser-anchor-secret');

    const maliciousYaml = [
      'proxies:',
      '  - name: !!js/function "function() { return process.env; }"',
      '    type: trojan',
      '    server: evil.example.com',
      '    port: 443',
      '    password: adjacent-yaml-secret-value',
    ].join('\n');

    const rejected = parseNodeInputBrowser(maliciousYaml);
    expect(rejected.nodes).toHaveLength(0);
    expect(rejected.warnings.length).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(rejected)).not.toContain('adjacent-yaml-secret-value');

    const customTagYaml = [
      'proxies:',
      '  - name: !evil payload',
      '    type: trojan',
      '    server: evil2.example.com',
      '    port: 443',
      '    password: custom-tag-secret',
    ].join('\n');
    const rejectedCustom = parseNodeInputBrowser(customTagYaml);
    expect(rejectedCustom.nodes).toHaveLength(0);
    expect(rejectedCustom.warnings.length).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(rejectedCustom)).not.toContain('custom-tag-secret');
  });

  it('handles zero-indent Clash proxies:, multi-line flow maps, vmess QUIC UDP tagging, and ssr URIs', () => {
    const zeroIndentClash = [
      'proxies:',
      '- name: Col0-Node',
      '  type: trojan',
      '  server: col0.example.com',
      '  port: 443',
      '  password: col0-secret-pass',
      '- {',
      '    name: "MultiLine-Flow",',
      '    type: vless,',
      '    server: multi.example.com,',
      '    port: 8443,',
      '    uuid: "multi-uuid-secret",',
      '    servername: "multi-sni.example.com"',
      '  }',
      'rules:',
      '  - MATCH,DIRECT',
    ].join('\n');

    const clashRes = parseSubscriptionWorker(zeroIndentClash);
    expect(clashRes.nodes).toHaveLength(2);
    expect(clashRes.nodes[0]).toMatchObject({ name: 'Col0-Node', host: 'col0.example.com', port: 443 });
    expect(clashRes.nodes[1]).toMatchObject({
      name: 'MultiLine-Flow',
      host: 'multi.example.com',
      port: 8443,
      sni: 'multi-sni.example.com',
    });
    expect(JSON.stringify(clashRes)).not.toContain('col0-secret-pass');
    expect(JSON.stringify(clashRes)).not.toContain('multi-uuid-secret');

    const vmessQuic = `vmess://${toBase64(
      JSON.stringify({
        ps: 'VM-QUIC',
        add: 'quic.example.com',
        port: 443,
        id: 'quic-uuid-secret',
        net: 'quic',
        tls: 'tls',
        sni: 'quic-sni.example.com',
      }),
      { urlSafe: true, pad: false },
    )}`;
    const ssrPassB64 = toBase64('ssr-pass-secret', { urlSafe: true, pad: false });
    const ssrRemarksB64 = toBase64('香港-SSR', { urlSafe: true, pad: false });
    const ssrUri = `ssr://${toBase64(
      `ssr.example.com:8388:origin:aes-256-cfb:plain:${ssrPassB64}/?remarks=${ssrRemarksB64}`,
      { urlSafe: true, pad: false },
    )}`;

    const uriRes = parseSubscriptionWorker(`${vmessQuic}\n${ssrUri}`);
    expect(uriRes.nodes).toHaveLength(2);
    expect(uriRes.nodes[0]).toMatchObject({
      name: 'VM-QUIC',
      transportFamily: 'udp',
      probeCapability: 'udp_unsupported',
    });
    expect(uriRes.nodes[1]).toMatchObject({
      name: '香港-SSR',
      host: 'ssr.example.com',
      port: 8388,
      protocolHint: 'ssr',
      probeCapability: 'tcp_supported',
    });
    expect(JSON.stringify(uriRes)).not.toContain('quic-uuid-secret');
    expect(JSON.stringify(uriRes)).not.toContain('ssr-pass-secret');
  });

  it('does not falsely flag plain Clash node names containing *2 or !tag-like text, and handles boolean vmess tls, legacy ss trailing slash, and hy2 port hopping', () => {
    const realWorldClash = [
      'proxies:',
      '  - name: 香港 01 *2',
      '    type: trojan',
      '    server: hk-mul.example.com',
      '    port: 443',
      '    password: hk-mul-secret',
      '    sni: hk-mul.example.com',
      '  - name: 美国 !低倍率',
      '    type: vless',
      '    server: us-low.example.com',
      '    port: 443',
      '    uuid: us-low-secret',
      '  - { name: "JP *0.5", type: trojan, server: jp-half.example.com, port: 443, password: "jp-half-secret" }',
    ].join('\n');

    const clashRes = parseSubscriptionWorker(realWorldClash);
    expect(clashRes.nodes).toHaveLength(3);
    expect(clashRes.unsupportedComplexYaml).toBeUndefined();
    expect(clashRes.nodes.map((n) => n.name)).toEqual(['香港 01 *2', '美国 !低倍率', 'JP *0.5']);
    expect(JSON.stringify(clashRes)).not.toContain('hk-mul-secret');
    expect(JSON.stringify(clashRes)).not.toContain('us-low-secret');
    expect(JSON.stringify(clashRes)).not.toContain('jp-half-secret');

    const vmessBoolTls = `vmess://${toBase64(
      JSON.stringify({
        ps: 'VM-BoolTLS',
        add: 'bool-tls.example.com',
        port: 443,
        id: 'bool-tls-secret',
        tls: true,
        host: 'ws-host.example.com',
      }),
      { urlSafe: true, pad: false },
    )}`;
    const ssLegacyTrailingSlash = `ss://${toBase64(
      'aes-256-gcm:slash-secret@ss-slash.example.com:8388/',
      { urlSafe: true, pad: false },
    )}#SS-Slash`;
    const hy2PortHop = 'hy2://hop-secret@hop.example.com:443,10000-20000?sni=hop.example.com#HY2-Hop';

    const uriRes = parseSubscriptionWorker([vmessBoolTls, ssLegacyTrailingSlash, hy2PortHop].join('\n'));
    expect(uriRes.nodes).toHaveLength(3);
    expect(uriRes.nodes[0]).toMatchObject({
      name: 'VM-BoolTLS',
      sni: 'ws-host.example.com',
    });
    expect(uriRes.nodes[1]).toMatchObject({
      name: 'SS-Slash',
      host: 'ss-slash.example.com',
      port: 8388,
    });
    expect(uriRes.nodes[2]).toMatchObject({
      name: 'HY2-Hop',
      host: 'hop.example.com',
      port: 443,
      probeCapability: 'udp_unsupported',
    });
    expect(JSON.stringify(uriRes)).not.toContain('bool-tls-secret');
    expect(JSON.stringify(uriRes)).not.toContain('slash-secret');
    expect(JSON.stringify(uriRes)).not.toContain('hop-secret');
  });

  it(
    'terminates cleanly on malformed FlowMappingParser arrays and deeply nested headers without infinite loop or stack overflow',
    { timeout: 1000 },
    () => {
      const malformedArrayClash =
        'proxies:\n  - { name: "A", type: vmess, server: a.example.com, port: 443, ws-opts: { headers: { Host: [} } } }\n';
      const malformedRes = parseSubscriptionWorker(malformedArrayClash);
      expect(malformedRes.nodes).toHaveLength(1);
      expect(malformedRes.nodes[0]).toMatchObject({
        name: 'A',
        host: 'a.example.com',
        port: 443,
      });

      const deepOpen = 'headers: { '.repeat(3000);
      const deepClose = ' }'.repeat(3000);
      const deepNestedClash = `proxies:\n  - { name: "Deep", type: vmess, server: deep.example.com, port: 443, ws-opts: { ${deepOpen}Host: "deep.sni.example.com"${deepClose} } }\n`;
      const deepRes = parseSubscriptionWorker(deepNestedClash);
      expect(deepRes.nodes).toHaveLength(1);
      expect(deepRes.nodes[0]).toMatchObject({
        name: 'Deep',
        host: 'deep.example.com',
        port: 443,
      });
    },
  );

  it('never leaks secrets preceding :// on non-URI lines into warnings[]', () => {
    const leakyLines = [
      'password: "secret_pw_123" # https://example.com',
      '- { name: "x", password: "LEAK_IN_FLOW", url: "https://a.com" }',
      'ftp://example.com/file',
      'trojan://valid-secret@ok.example.com:443?sni=ok.example.com#OK',
    ].join('\n');

    const res = parseSubscriptionWorker(leakyLines);
    expect(res.nodes).toHaveLength(1);
    expect(res.nodes[0]?.name).toBe('OK');
    expect(res.warnings).toEqual(['Skipped unsupported URI scheme: ftp']);
    const serialized = JSON.stringify(res);
    expect(serialized).not.toContain('secret_pw_123');
    expect(serialized).not.toContain('LEAK_IN_FLOW');
    expect(serialized).not.toContain('valid-secret');
  });

  it('flags complex top-level proxies: headers (&anchor, *alias, !!tag, inline flow array) as unsupportedComplexYaml', () => {
    const complexHeaders = [
      'proxies: &all\n  - { name: "A", type: trojan, server: a.example.com, port: 443, password: "s1" }\n',
      'base: &all\n  - { name: "A", type: trojan, server: a.example.com, port: 443, password: "s2" }\nproxies: *all\n',
      'proxies: !!seq\n  - { name: "A", type: trojan, server: a.example.com, port: 443, password: "s3" }\n',
      'proxies: [{ name: "A", type: trojan, server: a.example.com, port: 443, password: "s4" }]\n',
    ];

    for (const yamlText of complexHeaders) {
      const res = parseSubscriptionWorker(yamlText);
      expect(res.format).toBe('clash-stream');
      expect(res.unsupportedComplexYaml).toBe(true);
      expect(res.warnings.length).toBeGreaterThanOrEqual(1);
      expect(JSON.stringify(res)).not.toMatch(/s[1-4]/);
    }
  });

  it('preserves fields after inline # comments inside multi-line Clash flow mappings', () => {
    const commentedMultiLineFlow = [
      'proxies:',
      '  - {',
      '      name: "Comment-Flow", # node display name',
      '      type: trojan, # protocol type',
      '      server: flow-comment.example.com, # server host',
      '      port: 8443,',
      '      password: "flow-comment-secret", # stripped password',
      '      sni: "flow-sni.example.com" # tls sni',
      '    }',
      'rules:',
      '  - MATCH,DIRECT',
    ].join('\n');

    const res = parseSubscriptionWorker(commentedMultiLineFlow);
    expect(res.nodes).toHaveLength(1);
    expect(res.nodes[0]).toMatchObject({
      name: 'Comment-Flow',
      host: 'flow-comment.example.com',
      port: 8443,
      sni: 'flow-sni.example.com',
      probeCapability: 'tcp_supported',
    });
    expect(res.strippedSecretCount).toBe(1);
    expect(JSON.stringify(res)).not.toContain('flow-comment-secret');
  });

  it('allows unquoted Clash node names containing comma or bracket followed by * while rejecting real YAML anchors/aliases (I7)', () => {
    const clashYaml = [
      'proxies:',
      '  - name: 香港, *2',
      '    type: trojan',
      '    server: hk-mul.example.com',
      '    port: 443',
      '    password: secret-hk-password',
      '  - name: 日本 [IPLC] *1.5',
      '    type: vmess',
      '    server: jp-iplc.example.com',
      '    port: 8443',
      '    uuid: 11111111-1111-1111-1111-111111111111',
      '  - name: *forged_alias',
      '    type: trojan',
      '    server: evil-alias.example.com',
      '    port: 443',
      '  - name: &forged_anchor BadAnchor',
      '    type: trojan',
      '    server: evil-anchor.example.com',
      '    port: 443',
      '  - {name: FlowAlias, server: *flow_alias, port: 443, type: trojan}',
      'rules:',
      '  - MATCH,DIRECT',
    ].join('\n');

    const res = parseSubscriptionWorker(clashYaml);
    expect(res.nodes).toHaveLength(2);
    expect(res.nodes[0]).toMatchObject({
      name: '香港, *2',
      host: 'hk-mul.example.com',
      port: 443,
    });
    expect(res.nodes[1]).toMatchObject({
      name: '日本 [IPLC] *1.5',
      host: 'jp-iplc.example.com',
      port: 8443,
    });
    expect(res.warnings.some((w) => /anchor|alias/i.test(w))).toBe(true);
    expect(JSON.stringify(res)).not.toContain('secret-hk-password');
    expect(JSON.stringify(res)).not.toContain('evil-alias.example.com');
    expect(JSON.stringify(res)).not.toContain('evil-anchor.example.com');
  });

  it('detects literal IPv6 and word-boundary v6 hints without false positives on dev6/srv60', () => {
    expect(inferIpProtocolHint({ host: '2001:db8::1', name: 'HK' })).toMatchObject({
      detectedIpProtocol: 'ipv6',
      ipProtocolSource: 'literal',
      heuristicHint: null,
    });
    expect(inferIpProtocolHint({ host: '[2001:DB8::1]', name: 'HK' })).toMatchObject({
      detectedIpProtocol: 'ipv6',
      ipProtocolSource: 'literal',
      heuristicHint: null,
    });
    expect(inferIpProtocolHint({ host: '1.2.3.4', name: 'US' })).toMatchObject({
      detectedIpProtocol: 'ipv4',
      ipProtocolSource: 'literal',
      heuristicHint: null,
    });

    expect(inferIpProtocolHint({ host: 'v6.example.com', name: 'JP' })).toMatchObject({
      detectedIpProtocol: 'ipv6',
      ipProtocolSource: 'heuristic_v6',
      heuristicHint: 'ipv6',
    });
    expect(inferIpProtocolHint({ host: 'ipv6-hk.example.com', name: 'HK' }).heuristicHint).toBe(
      'ipv6',
    );
    expect(inferIpProtocolHint({ host: 'v601.example.com', name: 'SG' }).heuristicHint).toBe(
      'ipv6',
    );
    expect(inferIpProtocolHint({ host: 'node1.example.com', name: '香港-v6' })).toMatchObject({
      detectedIpProtocol: 'ipv6',
      ipProtocolSource: 'heuristic_v6',
      heuristicHint: 'ipv6',
    });
    expect(
      inferIpProtocolHint({ host: 'node1.example.com', name: '【IPv6】新加坡' }).heuristicHint,
    ).toBe('ipv6');
    expect(
      inferIpProtocolHint({ host: 'node1.example.com', name: 'HK', tags: ['relay', 'ipv6'] })
        .heuristicHint,
    ).toBe('ipv6');

    expect(inferIpProtocolHint({ host: 'v4.example.com', name: 'JP' })).toMatchObject({
      detectedIpProtocol: 'ipv4',
      ipProtocolSource: 'heuristic_v4',
      heuristicHint: 'ipv4',
    });
    expect(inferIpProtocolHint({ host: 'node1.example.com', name: '美国_ipv4' })).toMatchObject({
      detectedIpProtocol: 'ipv4',
      ipProtocolSource: 'heuristic_v4',
      heuristicHint: 'ipv4',
    });

    // Review Focus #4 false-positive protection
    expect(inferIpProtocolHint({ host: 'dev6.example.com', name: 'srv60' })).toMatchObject({
      detectedIpProtocol: 'unknown',
      ipProtocolSource: 'unknown',
      heuristicHint: null,
    });
    expect(
      inferIpProtocolHint({ host: 'v6test.example.com', name: 'node60', tags: ['rev6'] }),
    ).toMatchObject({
      detectedIpProtocol: 'unknown',
      ipProtocolSource: 'unknown',
      heuristicHint: null,
    });
    expect(inferIpProtocolHint({ host: 'dev4.example.com', name: 'srv40' })).toMatchObject({
      detectedIpProtocol: 'unknown',
      ipProtocolSource: 'unknown',
      heuristicHint: null,
    });
    // Conflicting v4 + v6 hints remain unknown until DoH resolves
    expect(inferIpProtocolHint({ host: 'dual.example.com', name: 'HK v4 v6' })).toMatchObject({
      detectedIpProtocol: 'unknown',
      ipProtocolSource: 'unknown',
      heuristicHint: null,
    });
  });

  it('populates inferredIpProtocol on ParsedEndpoint across parsers', () => {
    const input = [
      'trojan://pw1@[2001:db8::1]:443#HK-Literal-V6',
      'trojan://pw2@1.2.3.4:443#US-Literal-V4',
      'trojan://pw3@v6.example.com:443#JP-Domain-V6',
      'trojan://pw4@node1.example.com:443#香港-v6',
      'trojan://pw5@dev6.example.com:443#srv60',
    ].join('\n');

    const res = parseNodeInputBrowser(input);
    expect(res.nodes).toHaveLength(5);
    assertOnlyAllowedKeys(res.nodes);
    expect(res.nodes.map((n) => n.inferredIpProtocol)).toEqual([
      'ipv6',
      'ipv4',
      'ipv6',
      'ipv6',
      'unknown',
    ]);
  });
});



