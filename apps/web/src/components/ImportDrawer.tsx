import { parseNodeInputBrowser, type ParsedEndpoint } from '@nodecheck/shared';
import { AlertTriangle, CheckCircle2, FileUp, ShieldCheck, Upload } from 'lucide-react';
import { useMemo, useRef, useState } from 'react';
import {
  api,
  ApiClientError,
  type AllowlistedEndpointPayload,
  type ImportNodesResponse,
} from '../lib/api';
import { AlertBanner, Badge, Button, Drawer, Input, Textarea } from './ui/primitives';

export interface ImportDrawerProps {
  open: boolean;
  onClose: () => void;
  onImported?: (result: ImportNodesResponse) => void;
}

function toCleanAllowlistedEndpoint(node: ParsedEndpoint): AllowlistedEndpointPayload {
  const clean: AllowlistedEndpointPayload = {
    name: node.name,
    host: node.host,
    port: node.port,
    sni: node.sni,
    protocolHint: node.protocolHint,
    transportFamily: node.transportFamily,
  };
  if (node.tags && node.tags.length > 0) {
    clean.tags = [...node.tags];
  }
  if (node.groupName) {
    clean.groupName = node.groupName;
  }
  return clean;
}

export function ImportDrawer({ open, onClose, onImported }: ImportDrawerProps) {
  const [rawText, setRawText] = useState('');
  const [defaultGroup, setDefaultGroup] = useState('');
  const [defaultTagsText, setDefaultTagsText] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successResult, setSuccessResult] = useState<ImportNodesResponse | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const parsed = useMemo(() => parseNodeInputBrowser(rawText), [rawText]);

  const udpCount = useMemo(
    () => parsed.nodes.filter((n) => n.probeCapability === 'udp_unsupported').length,
    [parsed.nodes],
  );

  const handleFileChange = async (file: File | null | undefined) => {
    if (!file) return;
    setErrorMsg(null);
    setSuccessResult(null);
    try {
      const content = await file.text();
      setRawText(content);
    } catch {
      setErrorMsg('无法读取所选文件内容，请确认文件为 UTF-8 文本格式。');
    }
  };

  const handleSubmit = async () => {
    if (parsed.nodes.length === 0) return;
    setSubmitting(true);
    setErrorMsg(null);
    setSuccessResult(null);

    try {
      // Strictly construct allowlisted JSON payload — raw text & proxy credentials NEVER leave the browser.
      const endpoints = parsed.nodes.map(toCleanAllowlistedEndpoint);
      const parsedTags = defaultTagsText
        .split(/[,，\s]+/)
        .map((t) => t.trim())
        .filter((t) => t.length > 0);

      const res = await api.nodes.importEndpoints({
        endpoints,
        groupName: defaultGroup.trim() || null,
        tags: parsedTags.length > 0 ? parsedTags : undefined,
      });

      setSuccessResult(res);
      onImported?.(res);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setErrorMsg(err.message);
      } else {
        setErrorMsg('导入失败，请稍后重试。');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleResetAndClose = () => {
    setErrorMsg(null);
    setSuccessResult(null);
    onClose();
  };

  return (
    <Drawer
      open={open}
      onClose={handleResetAndClose}
      title="批量导入节点（浏览器本地预解析）"
      subtitle="支持 VLESS / VMess / Trojan / SS / Hysteria2 / TUIC 链接、Base64 订阅、Clash YAML、sing-box JSON 及 host:port"
      widthClass="max-w-3xl"
      footer={
        <>
          <Button variant="outline" onClick={handleResetAndClose} disabled={submitting}>
            取消
          </Button>
          <Button
            variant="primary"
            onClick={handleSubmit}
            disabled={submitting || parsed.nodes.length === 0}
          >
            <Upload className="h-3.5 w-3.5" />
            {submitting ? '正在导入...' : `确认导入（${parsed.nodes.length} 个端点）`}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="flex items-start gap-2.5 rounded-md border border-emerald-200 bg-emerald-50/70 px-3.5 py-2.5 text-xs text-emerald-900">
          <ShieldCheck className="h-4 w-4 text-emerald-600 shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold">纯浏览器本地解析保护：</span>
            密码、UUID、Reality 公钥（pbk/sid）、私钥等代理凭据均在本地浏览器即时剥离，仅将纯净的
            <span className="font-mono-code mx-1">host / port / sni / 协议类型</span>
            白名单字段提交至后端。
          </div>
        </div>

        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <label htmlFor="import-raw-input" className="text-xs font-semibold text-[#0F172A]">
              节点链接或配置内容
            </label>
            <div className="flex items-center gap-2">
              <input
                ref={fileInputRef}
                type="file"
                accept=".yaml,.yml,.json,.txt,.conf"
                className="hidden"
                aria-label="选择本地配置文件"
                onChange={(e) => void handleFileChange(e.target.files?.[0])}
              />
              <Button
                variant="outline"
                size="xs"
                onClick={() => fileInputRef.current?.click()}
              >
                <FileUp className="h-3.5 w-3.5" />
                从本地文件读取
              </Button>
              {rawText.length > 0 ? (
                <Button
                  variant="ghost"
                  size="xs"
                  onClick={() => {
                    setRawText('');
                    setSuccessResult(null);
                    setErrorMsg(null);
                  }}
                >
                  清空
                </Button>
              ) : null}
            </div>
          </div>
          <Textarea
            id="import-raw-input"
            rows={7}
            value={rawText}
            onChange={(e) => {
              setRawText(e.target.value);
              setSuccessResult(null);
              setErrorMsg(null);
            }}
            placeholder={`粘贴任意格式，例如：\nvless://uuid@example.com:443?sni=cdn.example.com#Tokyo-01\nClash proxies: YAML / sing-box outbounds JSON / Base64 文本\n或每行一个 host:port[:sni]`}
            className="font-mono-code text-xs leading-5"
          />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label htmlFor="import-default-group" className="block text-xs font-medium text-slate-700 mb-1">
              默认分组（可选）
            </label>
            <Input
              id="import-default-group"
              value={defaultGroup}
              onChange={(e) => setDefaultGroup(e.target.value)}
              placeholder="例如：主力亚太 / 备用线路"
            />
          </div>
          <div>
            <label htmlFor="import-default-tags" className="block text-xs font-medium text-slate-700 mb-1">
              默认标签（可选，逗号分隔）
            </label>
            <Input
              id="import-default-tags"
              value={defaultTagsText}
              onChange={(e) => setDefaultTagsText(e.target.value)}
              placeholder="例如：jp, reality, 生产"
            />
          </div>
        </div>

        {/* Live local parse metrics */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
          <div className="rounded-md border border-[#E2E8F0] bg-slate-50/70 px-3 py-2">
            <div className="text-[11px] text-slate-500">已解析有效端点</div>
            <div
              data-testid="parsed-node-count"
              className="mt-0.5 text-lg font-semibold text-[#0F172A] tabular-nums"
            >
              {parsed.nodes.length}
            </div>
          </div>
          <div className="rounded-md border border-emerald-200 bg-emerald-50/50 px-3 py-2">
            <div className="text-[11px] text-emerald-700">已剥离凭据数</div>
            <div
              data-testid="stripped-secret-count"
              className="mt-0.5 text-lg font-semibold text-emerald-700 tabular-nums"
            >
              {parsed.strippedSecretCount}
            </div>
          </div>
          <div className="rounded-md border border-[#E2E8F0] bg-slate-50/70 px-3 py-2">
            <div className="text-[11px] text-slate-500">本地去重跳过</div>
            <div className="mt-0.5 text-lg font-semibold text-slate-700 tabular-nums">
              {parsed.duplicateCount}
            </div>
          </div>
          <div className="rounded-md border border-violet-200 bg-violet-50/50 px-3 py-2">
            <div className="text-[11px] text-violet-700">UDP 暂不支持</div>
            <div className="mt-0.5 text-lg font-semibold text-violet-700 tabular-nums">
              {udpCount}
            </div>
          </div>
        </div>

        {parsed.warnings.length > 0 ? (
          <AlertBanner tone="warning" title={`解析提示（${parsed.warnings.length} 条）`}>
            <ul className="list-disc pl-4 space-y-0.5">
              {parsed.warnings.slice(0, 6).map((w, idx) => (
                <li key={idx}>{w}</li>
              ))}
              {parsed.warnings.length > 6 ? (
                <li>另有 {parsed.warnings.length - 6} 条解析警告已省略</li>
              ) : null}
            </ul>
          </AlertBanner>
        ) : null}

        {errorMsg ? (
          <AlertBanner tone="danger" title="导入失败">
            {errorMsg}
          </AlertBanner>
        ) : null}

        {successResult ? (
          <AlertBanner tone="success" title="导入完成">
            <div className="flex items-center gap-1.5">
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
              <span>
                新增 {successResult.addedCount} 个节点，跳过已存在 {successResult.skippedCount} 个。
              </span>
            </div>
          </AlertBanner>
        ) : null}

        {/* Clean endpoint preview table */}
        {parsed.nodes.length > 0 ? (
          <div className="rounded-md border border-[#E2E8F0] overflow-hidden">
            <div className="flex items-center justify-between bg-slate-50 px-3 py-2 border-b border-[#E2E8F0]">
              <span className="text-xs font-medium text-slate-700">
                即将提交的纯净端点预览（识别格式：{parsed.format}）
              </span>
              {udpCount > 0 ? (
                <span className="inline-flex items-center gap-1 text-[11px] text-violet-700">
                  <AlertTriangle className="h-3 w-3" />
                  UDP 节点将保留入库并标记为「暂不支持」
                </span>
              ) : null}
            </div>
            <div className="max-h-64 overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 bg-white border-b border-[#E2E8F0] text-slate-500">
                  <tr>
                    <th className="px-3 py-2 font-medium">名称</th>
                    <th className="px-3 py-2 font-medium">端点</th>
                    <th className="px-3 py-2 font-medium">SNI</th>
                    <th className="px-3 py-2 font-medium">协议 / 能力</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {parsed.nodes.slice(0, 100).map((ep) => (
                    <tr key={ep.identityKey} className="hover:bg-slate-50/70">
                      <td className="px-3 py-1.5 font-medium text-[#0F172A] max-w-[180px] truncate">
                        {ep.name}
                      </td>
                      <td className="px-3 py-1.5 font-mono-code text-slate-700 tabular-nums">
                        {ep.endpointKey}
                      </td>
                      <td className="px-3 py-1.5 font-mono-code text-slate-500 max-w-[160px] truncate">
                        {ep.sni ?? '—'}
                      </td>
                      <td className="px-3 py-1.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge tone="neutral">{ep.protocolHint ?? ep.transportFamily}</Badge>
                          {ep.inferredIpProtocol === 'ipv6' ? (
                            <Badge tone="cobalt">IPv6</Badge>
                          ) : ep.inferredIpProtocol === 'ipv4' ? (
                            <Badge tone="neutral">IPv4</Badge>
                          ) : null}
                          {ep.probeCapability === 'udp_unsupported' ? (
                            <Badge tone="violet">暂不支持（UDP）</Badge>
                          ) : (
                            <Badge tone="emerald">TCP 可探活</Badge>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {parsed.nodes.length > 100 ? (
                <div className="border-t border-[#E2E8F0] bg-slate-50 px-3 py-1.5 text-[11px] text-slate-500">
                  仅展示前 100 条预览，提交时将导入全部 {parsed.nodes.length} 个有效端点。
                </div>
              ) : null}
            </div>
          </div>
        ) : null}
      </div>
    </Drawer>
  );
}
