import { APP_VERSION, DEFAULT_UPDATE_REPOSITORY, type SystemUpdateCheckData } from '@nodecheck/shared';
import { ArrowUpCircle, CheckCircle2, ExternalLink, RefreshCw } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { api, ApiClientError } from '../lib/api';
import { formatDateTime } from '../lib/utils';
import { AlertBanner, Badge, Button, Card, CardContent, CardHeader, CardTitle } from './ui/primitives';

export interface SystemUpdateCardProps {
  updateInfo?: SystemUpdateCheckData | null;
  updateLoading?: boolean;
  skipInitialFetch?: boolean;
  onUpdateInfoChange?: (info: SystemUpdateCheckData) => void;
}

const SOURCE_LABELS: Record<'github_release' | 'github_package_json', string> = {
  github_release: 'GitHub Release',
  github_package_json: 'GitHub main 分支 package.json',
};

function isSafeGithubHref(raw: string | null | undefined): raw is string {
  if (!raw) return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' && parsed.hostname === 'github.com';
  } catch {
    return false;
  }
}

export function SystemUpdateCard({
  updateInfo = null,
  updateLoading = false,
  skipInitialFetch = false,
  onUpdateInfoChange,
}: SystemUpdateCardProps) {
  const [localInfo, setLocalInfo] = useState<SystemUpdateCheckData | null>(updateInfo);
  const [initialLoading, setInitialLoading] = useState(false);
  const [manualChecking, setManualChecking] = useState(false);
  const [requestError, setRequestError] = useState<string | null>(null);
  const onUpdateInfoChangeRef = useRef(onUpdateInfoChange);
  onUpdateInfoChangeRef.current = onUpdateInfoChange;

  useEffect(() => {
    if (updateInfo !== null) {
      setLocalInfo(updateInfo);
      setInitialLoading(false);
    }
  }, [updateInfo]);

  useEffect(() => {
    if (skipInitialFetch || updateInfo !== null) {
      setInitialLoading(false);
      return;
    }
    let cancelled = false;
    setInitialLoading(true);
    api.settings
      .getUpdateStatus()
      .then((res) => {
        if (cancelled) return;
        setLocalInfo(res);
        setRequestError(null);
        onUpdateInfoChangeRef.current?.(res);
      })
      .catch((err) => {
        if (cancelled) return;
        setRequestError(err instanceof ApiClientError ? err.message : '检查系统更新失败');
      })
      .finally(() => {
        if (!cancelled) setInitialLoading(false);
      });
    return () => {
      cancelled = true;
      setInitialLoading(false);
    };
  }, [skipInitialFetch, updateInfo]);

  const handleCheckNow = async () => {
    setManualChecking(true);
    setRequestError(null);
    try {
      const res = await api.settings.checkUpdateNow();
      setLocalInfo(res);
      onUpdateInfoChangeRef.current?.(res);
    } catch (err) {
      setRequestError(err instanceof ApiClientError ? err.message : '检查系统更新失败');
    } finally {
      setManualChecking(false);
    }
  };

  const info = updateInfo ?? localInfo;
  const checking = manualChecking || initialLoading || updateLoading;
  const hasUpdate = info?.hasUpdate === true;
  const displayError = requestError ?? info?.error ?? null;
  const repo = info?.repository || DEFAULT_UPDATE_REPOSITORY;
  const safeHref = isSafeGithubHref(info?.releaseUrl)
    ? info.releaseUrl
    : `https://github.com/${repo}`;

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center gap-2">
          <ArrowUpCircle className={`h-4 w-4 ${hasUpdate ? 'text-rose-500' : 'text-slate-500'}`} />
          <CardTitle>系统更新</CardTitle>
          {hasUpdate ? (
            <Badge tone="rose">发现新版本</Badge>
          ) : info && info.latestVersion && !displayError ? (
            <Badge tone="emerald">已是最新版本</Badge>
          ) : displayError ? (
            <Badge tone="amber">检查异常</Badge>
          ) : (
            <Badge tone="neutral">待检测</Badge>
          )}
        </div>
        <Button
          variant="outline"
          size="sm"
          disabled={checking}
          onClick={() => void handleCheckNow()}
        >
          <RefreshCw className={`h-3.5 w-3.5 ${checking ? 'animate-spin' : ''}`} />
          {checking ? '检查中...' : '立即检查更新'}
        </Button>
      </CardHeader>
      <CardContent className="space-y-3">
        {hasUpdate ? (
          <AlertBanner tone="warning" title={`检测到新版本 ${info?.latestVersion ?? ''}`}>
            当前运行版本为 <strong>{info?.currentVersion ?? APP_VERSION}</strong>，建议及时拉取最新代码并重新部署至 Cloudflare Workers。
          </AlertBanner>
        ) : null}

        {displayError ? (
          <AlertBanner tone="danger" title="版本检测未能连接上游">
            {displayError}
          </AlertBanner>
        ) : null}

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div className="rounded-md border border-[#E2E8F0] bg-slate-50/70 p-3 space-y-1">
            <div className="text-slate-500">当前版本</div>
            <div className="text-sm font-semibold text-[#0F172A] tabular-nums">
              {info?.currentVersion ?? APP_VERSION}
            </div>
          </div>
          <div className="rounded-md border border-[#E2E8F0] bg-slate-50/70 p-3 space-y-1">
            <div className="text-slate-500">最新远程版本</div>
            <div className="flex items-center gap-1.5 text-sm font-semibold tabular-nums">
              <span className={hasUpdate ? 'text-rose-600' : 'text-[#0F172A]'}>
                {info?.latestVersion ?? '—'}
              </span>
              {!hasUpdate && info?.latestVersion ? (
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 shrink-0" />
              ) : null}
            </div>
          </div>
          <div className="rounded-md border border-[#E2E8F0] bg-slate-50/70 p-3 space-y-1">
            <div className="text-slate-500">上次检查时间</div>
            <div className="text-xs font-medium text-[#0F172A] tabular-nums">
              {info?.checkedAt ? formatDateTime(info.checkedAt) : '尚未检查'}
            </div>
            {info?.source ? (
              <div className="text-[11px] text-slate-400">
                来源：{SOURCE_LABELS[info.source]}
                {info.cached ? '（缓存）' : ''}
              </div>
            ) : null}
          </div>
        </div>

        {info?.releaseNotes ? (
          <div className="rounded-md border border-[#E2E8F0] bg-slate-50/50 p-3 space-y-1">
            <div className="text-xs font-medium text-slate-700">
              {info.releaseTitle ? `更新说明 · ${info.releaseTitle}` : '更新说明'}
            </div>
            <pre className="text-xs text-slate-600 whitespace-pre-wrap break-words font-sans leading-5 max-h-48 overflow-y-auto">
              {info.releaseNotes}
            </pre>
          </div>
        ) : null}

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-xs text-slate-500">
          <span>
            上游仓库：<code className="font-mono-code text-slate-700">{repo}</code>
          </span>
          <a
            href={safeHref}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 font-medium text-[#1D4ED8] hover:underline"
          >
            前往 GitHub 查看更新
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
        </div>
      </CardContent>
    </Card>
  );
}
