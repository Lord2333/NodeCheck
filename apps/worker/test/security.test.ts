import { describe, expect, it, vi } from 'vitest';
import {
  constantTimeEqual,
  decryptSecret,
  encryptSecret,
  hashPassword,
  maskSecret,
  sha256Hex,
  verifyPassword,
} from '../src/security/crypto';
import { createLogger, redactSensitive } from '../src/security/redact';
import { assertSafePublicUrl, safeFetchWithRedirects } from '../src/security/ssrf';

describe('security primitives', () => {
  const masterKey = btoa('0123456789abcdef0123456789abcdef');

  describe('crypto: PBKDF2-100k, SHA-256, AES-256-GCM+AAD, masking', () => {
    it('hashes and verifies password using PBKDF2-SHA256 100k iterations', async () => {
      const record = await hashPassword('S3cur3!Pass');
      expect(record.iterations).toBe(100_000);
      expect(record.hashVersion).toBe('v1');
      expect(record.salt).toMatch(/^[0-9a-f]{32}$/);
      expect(record.hash).toMatch(/^[0-9a-f]{64}$/);
      expect(await verifyPassword('S3cur3!Pass', record)).toBe(true);
      expect(await verifyPassword('wrong', record)).toBe(false);

      const second = await hashPassword('S3cur3!Pass');
      expect(second.salt).not.toBe(record.salt);
      expect(second.hash).not.toBe(record.hash);

      const deterministic = await hashPassword('S3cur3!Pass', record.salt);
      expect(deterministic.hash).toBe(record.hash);
    });

    it('rejects tampered or invalid stored password hash metadata', async () => {
      const record = await hashPassword('S3cur3!Pass');
      expect(
        await verifyPassword('S3cur3!Pass', {
          ...record,
          hashVersion: 'v2' as 'v1',
        }),
      ).toBe(false);
      expect(
        await verifyPassword('S3cur3!Pass', {
          ...record,
          iterations: 1,
        }),
      ).toBe(false);
      expect(
        await verifyPassword('S3cur3!Pass', {
          ...record,
          hash: 'zzzz',
        }),
      ).toBe(false);
      expect(
        await verifyPassword('S3cur3!Pass', {
          ...record,
          salt: 'not-hex',
        }),
      ).toBe(false);
    });

    it('computes SHA-256 hex digest and constant-time byte equality', async () => {
      expect(await sha256Hex('abc')).toBe(
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      );
      expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3]))).toBe(true);
      expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]))).toBe(false);
      expect(constantTimeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2]))).toBe(false);
    });

    it('rejects ciphertext swapped to a different record AAD', async () => {
      const ct = await encryptSecret(masterKey, 'bt_secret_123', 'provider_accounts:p1:credentials');
      expect(ct.startsWith('v1:')).toBe(true);
      expect(await decryptSecret(masterKey, ct, 'provider_accounts:p1:credentials')).toBe(
        'bt_secret_123',
      );
      await expect(
        decryptSecret(masterKey, ct, 'provider_accounts:p2:credentials'),
      ).rejects.toThrow();
    });

    it('handles empty/unicode plaintext and rejects tampered IV, ciphertext, version prefix, or invalid keys', async () => {
      const aad = 'subscriptions:s1:url';
      const ct1 = await encryptSecret(masterKey, '节点订阅🔑', aad);
      const ct2 = await encryptSecret(masterKey, '节点订阅🔑', aad);
      expect(ct1).not.toBe(ct2); // random 12-byte IV
      expect(await decryptSecret(masterKey, ct1, aad)).toBe('节点订阅🔑');

      const emptyCt = await encryptSecret(masterKey, '', aad);
      expect(await decryptSecret(masterKey, emptyCt, aad)).toBe('');

      const bomCt = await encryptSecret(masterKey, '\uFEFFleading-bom', aad);
      expect(await decryptSecret(masterKey, bomCt, aad)).toBe('\uFEFFleading-bom');

      const parts = ct1.split(':');
      expect(parts).toHaveLength(3);
      const [ver, ivB64, bodyB64] = parts as [string, string, string];
      expect(ver).toBe('v1');

      // Tampered version prefix
      await expect(decryptSecret(masterKey, `v2:${ivB64}:${bodyB64}`, aad)).rejects.toThrow();

      // Tampered IV (flip first byte)
      const ivBytes = Uint8Array.from(atob(ivB64), (c) => c.charCodeAt(0));
      expect(ivBytes.length).toBe(12);
      ivBytes[0] = (ivBytes[0] ?? 0) ^ 0xff;
      const badIv = btoa(String.fromCharCode(...ivBytes));
      await expect(decryptSecret(masterKey, `v1:${badIv}:${bodyB64}`, aad)).rejects.toThrow();

      // Tampered ciphertext (flip last byte)
      const bodyBytes = Uint8Array.from(atob(bodyB64), (c) => c.charCodeAt(0));
      bodyBytes[bodyBytes.length - 1] = (bodyBytes[bodyBytes.length - 1] ?? 0) ^ 0x01;
      const badBody = btoa(String.fromCharCode(...bodyBytes));
      await expect(decryptSecret(masterKey, `v1:${ivB64}:${badBody}`, aad)).rejects.toThrow();

      // Wrong master key
      const otherKey = btoa('fedcba9876543210fedcba9876543210');
      await expect(decryptSecret(otherKey, ct1, aad)).rejects.toThrow();

      // Invalid master key length (not 32 bytes)
      const shortKey = btoa('too-short');
      await expect(encryptSecret(shortKey, 'x', aad)).rejects.toThrow(/32 bytes/i);
      await expect(decryptSecret(shortKey, ct1, aad)).rejects.toThrow(/32 bytes/i);

      // Empty AAD rejected
      await expect(encryptSecret(masterKey, 'x', '')).rejects.toThrow(/AAD/i);
    });

    it('masks secrets without exposing full or middle values', () => {
      expect(maskSecret('')).toBe('');
      expect(maskSecret('abc')).toBe('****');
      expect(maskSecret('12345678')).toBe('****');
      expect(maskSecret('1234567890')).toBe('12****90');
      const masked = maskSecret('bt_secret_123456');
      expect(masked).toBe('bt_s****3456');
      expect(masked).not.toContain('secret');
    });
  });

  describe('ssrf: URL validation and redirect/streaming guards', () => {
    it('blocks private IPv4, IPv6 ULA, IPv4-mapped IPv6, and redirect hops to metadata IP', async () => {
      for (const bad of [
        'http://127.0.0.1/a',
        'http://127.0.0.1./a',
        'http://127.1/a',
        'http://0177.0.0.1/a',
        'http://127.255.255.254/a',
        'http://10.0.0.1/a',
        'http://172.16.0.1/a',
        'http://172.31.255.254/a',
        'http://192.168.1.1/a',
        'http://169.254.169.254/latest',
        'http://100.64.0.1/a',
        'http://100.127.255.254/a',
        'http://0.0.0.0/a',
        'http://224.0.0.1/a',
        'http://240.0.0.1/a',
        'http://255.255.255.255/a',
        'http://2130706433/a',
        'http://0x7f000001/a',
        'http://[::1]/a',
        'http://[0:0:0:0:0:0:0:1]/a',
        'http://[::]/a',
        'http://[fc00::1]/a',
        'http://[fd12:3456:789a::1]/a',
        'http://[fe80::1]/a',
        'http://[ff02::1]/a',
        'http://[::ffff:127.0.0.1]/a',
        'http://[::ffff:7f00:1]/a',
        'http://[::ffff:a9fe:a9fe]/latest',
        'http://[0:0:0:0:0:ffff:7f00:1]/a',
        'http://[64:ff9b::127.0.0.1]/a',
        'http://[2002:7f00:1::]/a',
        'file:///etc/passwd',
        'ftp://example.com/file',
        'javascript:alert(1)',
        'http://localhost:8080',
        'http://localhost./',
        'http://api.localhost/a',
        'http://printer.local/a',
        'http://metadata.google.internal/computeMetadata/v1/',
        'http://metadata/latest',
      ]) {
        expect(() => assertSafePublicUrl(bad), `expected blocked: ${bad}`).toThrow(/SSRF|blocked/i);
      }

      const mockFetch: typeof fetch = async () =>
        new Response(null, { status: 302, headers: { Location: 'http://169.254.169.254/' } });
      await expect(
        safeFetchWithRedirects('https://example.com/sub', {
          maxBytes: 1024,
          timeoutMs: 2000,
          maxRedirects: 3,
          fetchImpl: mockFetch,
        }),
      ).rejects.toThrow(/SSRF|blocked/i);

      // Protocol-relative redirect to metadata IP must also be blocked
      const protoRelativeRedirectFetch: typeof fetch = async () =>
        new Response(null, { status: 302, headers: { Location: '//169.254.169.254/latest' } });
      await expect(
        safeFetchWithRedirects('https://example.com/sub', {
          maxBytes: 1024,
          timeoutMs: 2000,
          maxRedirects: 3,
          fetchImpl: protoRelativeRedirectFetch,
        }),
      ).rejects.toThrow(/SSRF|blocked/i);
    });

    it('allows valid public IPv4, IPv6, and domain URLs', () => {
      for (const good of [
        'https://example.com/sub?a=1',
        'http://1.1.1.1/health',
        'http://172.15.0.1/ok',
        'http://172.32.0.1/ok',
        'http://100.63.255.255/ok',
        'http://100.128.0.1/ok',
        'https://[2606:4700:4700::1111]/dns-query',
      ]) {
        const parsed = assertSafePublicUrl(good);
        expect(parsed).toBeInstanceOf(URL);
      }
    });

    it('follows safe relative and cross-origin redirects, stripping sensitive headers cross-origin, and enforces maxRedirects', async () => {
      const seenRequests: Array<{ url: string; auth: string | null; custom: string | null }> = [];
      const mockFetch: typeof fetch = async (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const headers = new Headers(init?.headers);
        seenRequests.push({
          url,
          auth: headers.get('authorization'),
          custom: headers.get('x-trace'),
        });
        expect(init?.redirect).toBe('manual');

        if (url === 'https://example.com/start') {
          return new Response(null, { status: 302, headers: { Location: '/relative-hop' } });
        }
        if (url === 'https://example.com/relative-hop') {
          return new Response(null, {
            status: 301,
            headers: { Location: 'https://cdn.example.org/final' },
          });
        }
        return new Response('final-ok', { status: 200 });
      };

      const result = await safeFetchWithRedirects('https://example.com/start', {
        maxBytes: 1024,
        timeoutMs: 2000,
        maxRedirects: 3,
        init: { headers: { Authorization: 'Bearer secret', 'X-Trace': 't1' } },
        fetchImpl: mockFetch,
      });

      expect(result.response.status).toBe(200);
      expect(result.bodyText).toBe('final-ok');
      expect(seenRequests).toEqual([
        { url: 'https://example.com/start', auth: 'Bearer secret', custom: 't1' },
        { url: 'https://example.com/relative-hop', auth: 'Bearer secret', custom: 't1' },
        { url: 'https://cdn.example.org/final', auth: null, custom: 't1' },
      ]);

      // Exceeding maxRedirects
      await expect(
        safeFetchWithRedirects('https://example.com/start', {
          maxBytes: 1024,
          timeoutMs: 2000,
          maxRedirects: 1,
          fetchImpl: mockFetch,
        }),
      ).rejects.toThrow(/redirect/i);
    });

    it('enforces maxBytes strictly on streamed bytes (including multi-byte UTF-8) and decodes split UTF-8 cleanly', async () => {
      // '中文' is 6 UTF-8 bytes (2 characters); split across two chunks (2 bytes + 4 bytes)
      const utf8Bytes = new TextEncoder().encode('中文');
      expect(utf8Bytes.byteLength).toBe(6);

      const makeStreamFetch = (): typeof fetch => async () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(utf8Bytes.slice(0, 2));
              controller.enqueue(utf8Bytes.slice(2));
              controller.close();
            },
          }),
          { status: 200 },
        );

      // Exactly 6 bytes allowed -> decodes multi-byte split cleanly
      const ok = await safeFetchWithRedirects('https://example.com/utf8', {
        maxBytes: 6,
        timeoutMs: 2000,
        maxRedirects: 0,
        fetchImpl: makeStreamFetch(),
      });
      expect(ok.bodyText).toBe('中文');

      // 5 bytes cap -> rejects 6-byte UTF-8 response even though JS string length is 2
      await expect(
        safeFetchWithRedirects('https://example.com/utf8', {
          maxBytes: 5,
          timeoutMs: 2000,
          maxRedirects: 0,
          fetchImpl: makeStreamFetch(),
        }),
      ).rejects.toThrow(/maxBytes|size|limit/i);
    });

    it('aborts slow fetch and slow body stream when timeoutMs expires', async () => {
      const slowFetch: typeof fetch = (_input, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            reject(init.signal?.reason ?? new Error('aborted'));
          });
        });

      await expect(
        safeFetchWithRedirects('https://example.com/slow', {
          maxBytes: 1024,
          timeoutMs: 50,
          maxRedirects: 0,
          fetchImpl: slowFetch,
        }),
      ).rejects.toThrow(/timeout|abort/i);

      const hangingStreamFetch: typeof fetch = async () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new TextEncoder().encode('partial'));
              // Intentionally never closes to test stream timeout abort
            },
          }),
          { status: 200 },
        );

      await expect(
        safeFetchWithRedirects('https://example.com/slow-stream', {
          maxBytes: 1024,
          timeoutMs: 50,
          maxRedirects: 0,
          fetchImpl: hangingStreamFetch,
        }),
      ).rejects.toThrow(/timeout|abort/i);
    });

    it('rejects hostnames with leading dots or multiple trailing dots (preventing IPv4 parser differentials)', () => {
      for (const bad of [
        'http://0177.0.0.1../a',
        'http://0x7f.0.0.1../a',
        'http://127.1../a',
        'http://012.0.0.1../a',
        'http://.example.com/a',
        'http://a..example.com/a',
      ]) {
        expect(() => assertSafePublicUrl(bad), `expected blocked: ${bad}`).toThrow(/SSRF|blocked/i);
      }
      // Single trailing FQDN dot on a valid public domain remains allowed
      expect(assertSafePublicUrl('https://example.com./sub')).toBeInstanceOf(URL);
    });

    it('allows HEAD and null-body responses with large Content-Length and cancels streams on pre-aborted signals', async () => {
      // HEAD with Content-Length > maxBytes and null body succeeds with empty bodyText
      const headNullFetch: typeof fetch = async () =>
        new Response(null, { status: 200, headers: { 'Content-Length': '999999' } });
      const headResult = await safeFetchWithRedirects('https://example.com/large.bin', {
        maxBytes: 64,
        timeoutMs: 2000,
        maxRedirects: 0,
        init: { method: 'HEAD' },
        fetchImpl: headNullFetch,
      });
      expect(headResult.response.status).toBe(200);
      expect(headResult.bodyText).toBe('');

      // 204 No Content with large Content-Length and null body succeeds
      const noContentFetch: typeof fetch = async () =>
        new Response(null, { status: 204, headers: { 'Content-Length': '999999' } });
      const noContentResult = await safeFetchWithRedirects('https://example.com/empty', {
        maxBytes: 64,
        timeoutMs: 2000,
        maxRedirects: 0,
        fetchImpl: noContentFetch,
      });
      expect(noContentResult.response.status).toBe(204);
      expect(noContentResult.bodyText).toBe('');

      // HEAD returning a non-null stream cancels the body without rejecting on Content-Length
      let headStreamCancelled = false;
      const headStreamFetch: typeof fetch = async () =>
        new Response(
          new ReadableStream<Uint8Array>({
            cancel() {
              headStreamCancelled = true;
            },
          }),
          { status: 200, headers: { 'Content-Length': '999999' } },
        );
      const headStreamResult = await safeFetchWithRedirects('https://example.com/head-stream', {
        maxBytes: 64,
        timeoutMs: 2000,
        maxRedirects: 0,
        init: { method: 'HEAD' },
        fetchImpl: headStreamFetch,
      });
      expect(headStreamResult.bodyText).toBe('');
      expect(headStreamCancelled).toBe(true);

      // Signal already aborted right when fetch settles must cancel response.body
      let preAbortCancelled = false;
      const preAbortController = new AbortController();
      const preAbortFetch: typeof fetch = async () => {
        const res = new Response(
          new ReadableStream<Uint8Array>({
            start(c) {
              c.enqueue(new TextEncoder().encode('data'));
            },
            cancel() {
              preAbortCancelled = true;
            },
          }),
          { status: 200 },
        );
        preAbortController.abort(new Error('pre-aborted'));
        return res;
      };
      await expect(
        safeFetchWithRedirects('https://example.com/pre-abort', {
          maxBytes: 1024,
          timeoutMs: 2000,
          maxRedirects: 0,
          init: { signal: preAbortController.signal },
          fetchImpl: preAbortFetch,
        }),
      ).rejects.toThrow(/pre-aborted|abort/i);
      await Promise.resolve();
      expect(preAbortCancelled).toBe(true);

      // Signal aborting right before/during first read must cancel the locked reader cleanly
      let pullAbortCancelled = false;
      const pullAbortController = new AbortController();
      const pullAbortFetch: typeof fetch = async () =>
        new Response(
          new ReadableStream<Uint8Array>({
            pull() {
              pullAbortController.abort(new Error('aborted-during-pull'));
              return new Promise(() => {});
            },
            cancel() {
              pullAbortCancelled = true;
            },
          }),
          { status: 200 },
        );
      await expect(
        safeFetchWithRedirects('https://example.com/pull-abort', {
          maxBytes: 1024,
          timeoutMs: 2000,
          maxRedirects: 0,
          init: { signal: pullAbortController.signal },
          fetchImpl: pullAbortFetch,
        }),
      ).rejects.toThrow(/aborted-during-pull|abort/i);
      expect(pullAbortCancelled).toBe(true);
    });
  });

  describe('redact: recursive secret redaction and structured logger', () => {
    it('redacts Authorization headers, tokens, and api_key query params from structured logs', () => {
      const input = {
        url: 'https://t.bt.cn/api?api_key=SECRET99&id=1',
        headers: {
          Authorization: 'Bearer abc',
          'Set-Cookie': 'sid=cookie123; HttpOnly',
        },
        token: 'xyz',
        APIToken: 'acronym-tok-42',
        JWTSecret: 'acronym-sec-99',
        nested: {
          private_key: '-----BEGIN KEY-----',
          uuid: '550e8400-e29b-41d4-a716-446655440000',
          sign: 'sig123',
          passwd: 'pw1',
          endpoint_key: 'tcp:1.2.3.4:443',
        },
        err: new Error('upstream failed for https://user:pass99@sub.example.com/get?token=TOK77&flag=clash'),
      };

      const out = redactSensitive(input) as Record<string, unknown>;
      const json = JSON.stringify(out);

      expect(json).not.toContain('SECRET99');
      expect(json).not.toContain('Bearer abc');
      expect(json).not.toContain('cookie123');
      expect(json).not.toContain('xyz');
      expect(json).not.toContain('acronym-tok-42');
      expect(json).not.toContain('acronym-sec-99');
      expect(json).not.toContain('BEGIN KEY');
      expect(json).not.toContain('550e8400');
      expect(json).not.toContain('sig123');
      expect(json).not.toContain('pw1');
      expect(json).not.toContain('pass99');
      expect(json).not.toContain('TOK77');

      // Preserves non-sensitive fields and query parameter order
      expect(out.url).toBe('https://t.bt.cn/api?api_key=REDACTED&id=1');
      expect(json).toContain('flag=clash');
      expect(json).toContain('tcp:1.2.3.4:443');

      // Does not mutate inputs
      expect(input.token).toBe('xyz');
      expect(input.headers.Authorization).toBe('Bearer abc');
      expect(input.url).toContain('SECRET99');
      expect(input.err.message).toContain('TOK77');
    });

    it('redacts malformed URLs, relative query strings, non-HTTP(S) URIs, standalone auth, and concatenated compound keys', () => {
      const input = {
        malformedUrl: 'Failed https://t.bt.cn:99999/api?api_key=SECRET99&id=1',
        malformedUserinfoUrl: 'https://admin:pw99@t.bt.cn:99999/api?token=TOK99&id=2',
        relativeReq: 'GET /api?api_key=REL_KEY&token=REL_TOK&id=3 HTTP/1.1',
        wsUri: 'wss://host.example/ws?token=WS_SECRET&room=1',
        trojanUri: 'trojan://trojanPass99@host.example:443?sni=host.example#hk',
        vlessUri: 'vless://550e8400-e29b-41d4-a716-446655440000@host.example:443?security=tls',
        socksUri: 'socks5://socksUser:socksPass@host.example:1080',
        headers: new Headers({
          auth: 'hdr-auth-secret',
          'X-Auth': 'hdr-xauth-secret',
        }),
        auth: 'standalone-auth-secret',
        accesskey: 'cmp-access-key',
        secretkey: 'cmp-secret-key',
        privatekey: 'cmp-private-key',
        authtoken: 'cmp-auth-token',
        accesstoken: 'cmp-access-token',
        clientsecret: 'cmp-client-secret',
        appsecret: 'cmp-app-secret',
        author: 'kept-author',
        endpointkey: 'kept-endpoint-key',
      };

      const out = redactSensitive(input) as Record<string, unknown>;
      const json = JSON.stringify(out);

      for (const leaked of [
        'SECRET99',
        'admin:pw99',
        'pw99',
        'TOK99',
        'REL_KEY',
        'REL_TOK',
        'WS_SECRET',
        'trojanPass99',
        '550e8400-e29b-41d4-a716-446655440000',
        'socksUser',
        'socksPass',
        'hdr-auth-secret',
        'hdr-xauth-secret',
        'standalone-auth-secret',
        'cmp-access-key',
        'cmp-secret-key',
        'cmp-private-key',
        'cmp-auth-token',
        'cmp-access-token',
        'cmp-client-secret',
        'cmp-app-secret',
      ]) {
        expect(json, `should not leak ${leaked}`).not.toContain(leaked);
      }

      // Non-sensitive fields and parameters stay intact
      expect(out.malformedUrl).toBe('Failed https://t.bt.cn:99999/api?api_key=REDACTED&id=1');
      expect(out.malformedUserinfoUrl).toBe(
        'https://REDACTED:REDACTED@t.bt.cn:99999/api?token=REDACTED&id=2',
      );
      expect(out.relativeReq).toBe('GET /api?api_key=REDACTED&token=REDACTED&id=3 HTTP/1.1');
      expect(out.wsUri).toBe('wss://host.example/ws?token=REDACTED&room=1');
      expect(out.trojanUri).toBe('trojan://REDACTED@host.example:443?sni=host.example#hk');
      expect(out.vlessUri).toBe('vless://REDACTED@host.example:443?security=tls');
      expect(out.socksUri).toBe('socks5://REDACTED:REDACTED@host.example:1080');
      expect(out.author).toBe('kept-author');
      expect(out.endpointkey).toBe('kept-endpoint-key');
    });

    it(
      'redacts URLs after long alphanumeric/base64 prefixes in linear time without ReDoS backtracking',
      { timeout: 1000 },
      () => {
        const longAlpha = 'a'.repeat(60_000);
        const longBase64 = 'AbCd0123+/'.repeat(6_000);

        const alphaInput = `${longAlpha} https://example.com/sub?api_key=SECRET99&id=1`;
        const alphaOut = redactSensitive(alphaInput) as string;
        expect(alphaOut).toBe(`${longAlpha} https://example.com/sub?api_key=REDACTED&id=1`);

        const base64Input = `${longBase64} (trojan://pass99@host.example:443?token=TOK99)`;
        const base64Out = redactSensitive(base64Input) as string;
        expect(base64Out).toBe(`${longBase64} (trojan://REDACTED@host.example:443?token=REDACTED)`);
      },
    );

    it('handles circular references, shared references, and Headers instances safely', () => {
      const shared = { safe: 'ok', apiKey: 'hidden123' };
      const cyclic: Record<string, unknown> = {
        a: shared,
        b: shared,
        headers: new Headers({
          Authorization: 'Bearer secret-hdr',
          'X-Request-Id': 'req-42',
        }),
      };
      cyclic.self = cyclic;

      const out = redactSensitive(cyclic) as Record<string, unknown>;
      const json = JSON.stringify(out);
      expect(json).not.toContain('hidden123');
      expect(json).not.toContain('secret-hdr');
      expect(json).toContain('req-42');
      expect((out.a as Record<string, unknown>).safe).toBe('ok');
      expect((out.b as Record<string, unknown>).safe).toBe('ok');
      expect(out.self).toBe('[Circular]');
    });

    it('emits redacted structured JSON via console.log/warn/error in createLogger', () => {
      const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
      const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
      const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

      try {
        const logger = createLogger('probe.runner');
        logger.info('fetched https://t.bt.cn/api?api_key=TOPSECRET&id=9', {
          token: 'secret-tok',
          status: 200,
        });
        logger.warn('rate limited', { signature: 'sig-xyz' });
        logger.error('request failed', new Error('bad https://x.example/p?secret=S1'));

        expect(logSpy).toHaveBeenCalledTimes(1);
        expect(warnSpy).toHaveBeenCalledTimes(1);
        expect(errSpy).toHaveBeenCalledTimes(1);

        const infoEntry = JSON.parse(String(logSpy.mock.calls[0]?.[0])) as Record<string, unknown>;
        expect(infoEntry.scope).toBe('probe.runner');
        expect(infoEntry.level).toBe('info');
        expect(JSON.stringify(infoEntry)).not.toContain('TOPSECRET');
        expect(JSON.stringify(infoEntry)).not.toContain('secret-tok');
        expect(JSON.stringify(infoEntry)).toContain('id=9');
        expect(JSON.stringify(infoEntry)).toContain('200');

        const warnEntry = JSON.parse(String(warnSpy.mock.calls[0]?.[0])) as Record<string, unknown>;
        expect(warnEntry.level).toBe('warn');
        expect(JSON.stringify(warnEntry)).not.toContain('sig-xyz');

        const errEntry = JSON.parse(String(errSpy.mock.calls[0]?.[0])) as Record<string, unknown>;
        expect(errEntry.level).toBe('error');
        expect(JSON.stringify(errEntry)).not.toContain('S1');
      } finally {
        logSpy.mockRestore();
        warnSpy.mockRestore();
        errSpy.mockRestore();
      }
    });
  });
});
