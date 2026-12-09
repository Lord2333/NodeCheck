import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ImportDrawer } from '../src/components/ImportDrawer';

describe('ImportDrawer (browser-side credential stripping)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('parses vless/trojan/hysteria2 URIs locally, previews stripped secret count & UDP unsupported badge, and POSTs only clean allowlisted endpoints with X-NC-CSRF', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          ok: true,
          data: {
            addedCount: 3,
            updatedCount: 0,
            skippedCount: 0,
            duplicateCount: 0,
            strippedSecretCount: 0,
            format: 'endpoints',
            warnings: [],
            insertedNodeIds: ['node_1', 'node_2', 'node_3'],
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );
    vi.stubGlobal('fetch', fetchMock);

    const onImported = vi.fn();
    render(<ImportDrawer open={true} onClose={() => {}} onImported={onImported} />);

    const secretUuid = '11111111-2222-3333-4444-555555555555';
    const secretPbk = 'SUPER_SECRET_REALITY_PBK_999';
    const secretTrojanPass = 'TROJAN_TOP_SECRET_PWD_888';
    const secretHy2Pass = 'HY2_ULTRA_SECRET_PWD_777';

    const rawInput = [
      `vless://${secretUuid}@jp1.example.com:443?security=reality&sni=cdn.example.com&pbk=${secretPbk}&sid=a1b2c3d4#Tokyo-Reality`,
      `trojan://${secretTrojanPass}@hk1.example.com:8443?sni=hk-sni.example.com#HK-Trojan`,
      `hysteria2://${secretHy2Pass}@sg1.example.com:443?sni=sg-sni.example.com&obfs=salamander&obfs-password=OBFS_SECRET_666#SG-Hy2`,
    ].join('\n');

    const textarea = screen.getByLabelText(/节点链接或配置内容/);
    fireEvent.change(textarea, { target: { value: rawInput } });

    // Verify local preview stats before submitting
    expect(screen.getByTestId('parsed-node-count')).toHaveTextContent('3');
    const strippedCount = Number(screen.getByTestId('stripped-secret-count').textContent);
    expect(strippedCount).toBeGreaterThanOrEqual(3);
    expect(screen.getByText('暂不支持（UDP）')).toBeInTheDocument();
    expect(screen.getByText('jp1.example.com:443')).toBeInTheDocument();
    expect(screen.getByText('hk1.example.com:8443')).toBeInTheDocument();
    expect(screen.getByText('sg1.example.com:443')).toBeInTheDocument();

    // Submit import
    const submitBtn = screen.getByRole('button', { name: /确认导入/ });
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('/api/v1/nodes/import');
    expect(init.method).toBe('POST');
    expect(init.credentials).toBe('include');

    const headers = new Headers(init.headers);
    expect(headers.get('X-NC-CSRF')).toBe('1');

    const bodyStr = String(init.body ?? '');
    // Verify ZERO secrets ever leave the browser
    expect(bodyStr).not.toContain(secretUuid);
    expect(bodyStr).not.toContain(secretPbk);
    expect(bodyStr).not.toContain(secretTrojanPass);
    expect(bodyStr).not.toContain(secretHy2Pass);
    expect(bodyStr).not.toContain('OBFS_SECRET_666');
    expect(bodyStr).not.toContain('a1b2c3d4');

    const parsedBody = JSON.parse(bodyStr) as {
      rawText?: unknown;
      endpoints: Array<Record<string, unknown>>;
    };
    expect(parsedBody.rawText).toBeUndefined();
    expect(parsedBody.endpoints).toHaveLength(3);

    const allowedKeys = new Set([
      'name',
      'host',
      'port',
      'sni',
      'protocolHint',
      'transportFamily',
      'tags',
      'groupName',
    ]);
    for (const ep of parsedBody.endpoints) {
      for (const k of Object.keys(ep)) {
        expect(allowedKeys.has(k)).toBe(true);
      }
    }

    await waitFor(() => {
      expect(onImported).toHaveBeenCalledTimes(1);
    });
  });

  it('strips Clash YAML passwords/uuids locally before POSTing clean endpoints', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          ok: true,
          data: {
            addedCount: 2,
            updatedCount: 0,
            skippedCount: 0,
            duplicateCount: 0,
            strippedSecretCount: 0,
            format: 'endpoints',
            warnings: [],
            insertedNodeIds: ['node_a', 'node_b'],
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );
    vi.stubGlobal('fetch', fetchMock);

    render(<ImportDrawer open={true} onClose={() => {}} onImported={() => {}} />);

    const clashSecretPwd = 'CLASH_SS_SECRET_PASSWORD_42';
    const clashSecretUuid = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
    const clashYaml = [
      'proxies:',
      '  - name: "US-SS"',
      '    type: ss',
      '    server: us1.example.com',
      '    port: 8388',
      '    cipher: aes-256-gcm',
      `    password: "${clashSecretPwd}"`,
      '  - name: "DE-VLESS"',
      '    type: vless',
      '    server: de1.example.com',
      '    port: 443',
      `    uuid: "${clashSecretUuid}"`,
      '    servername: de-sni.example.com',
    ].join('\n');

    fireEvent.change(screen.getByLabelText(/节点链接或配置内容/), {
      target: { value: clashYaml },
    });

    expect(screen.getByTestId('parsed-node-count')).toHaveTextContent('2');
    expect(Number(screen.getByTestId('stripped-secret-count').textContent)).toBeGreaterThanOrEqual(2);

    fireEvent.click(screen.getByRole('button', { name: /确认导入/ }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const bodyStr = String(init.body ?? '');
    expect(bodyStr).not.toContain(clashSecretPwd);
    expect(bodyStr).not.toContain(clashSecretUuid);
    expect(bodyStr).toContain('us1.example.com');
    expect(bodyStr).toContain('de-sni.example.com');
  });
});
