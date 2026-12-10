import { APP_VERSION } from '@nodecheck/shared';
import { Lock, ShieldAlert } from 'lucide-react';
import { useEffect, useState, type FormEvent } from 'react';
import { BrandLogo } from '../components/BrandLogo';
import { api, ApiClientError } from '../lib/api';
import { AlertBanner, Button, Card, CardContent, Input } from '../components/ui/primitives';

export interface LoginPageProps {
  onLoggedIn: () => void;
}

export function LoginPage({ onLoggedIn }: LoginPageProps) {
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [lockSecondsLeft, setLockSecondsLeft] = useState<number>(0);

  useEffect(() => {
    if (lockSecondsLeft <= 0) return;
    const timer = window.setInterval(() => {
      setLockSecondsLeft((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [lockSecondsLeft]);

  const formatCountdown = (sec: number): string => {
    const mins = Math.floor(sec / 60);
    const rem = sec % 60;
    if (mins > 0) return `${mins} 分 ${String(rem).padStart(2, '0')} 秒`;
    return `${rem} 秒`;
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!password.trim() || lockSecondsLeft > 0) return;
    setSubmitting(true);
    setErrorMsg(null);

    try {
      await api.auth.login(password);
      setPassword('');
      onLoggedIn();
    } catch (err) {
      if (err instanceof ApiClientError) {
        const details =
          err.details && typeof err.details === 'object'
            ? (err.details as Record<string, unknown>)
            : null;

        if (err.status === 429) {
          const retryAfterSec =
            typeof details?.retryAfterSec === 'number' && details.retryAfterSec > 0
              ? Math.ceil(details.retryAfterSec)
              : 60;
          setLockSecondsLeft(retryAfterSec);
          setErrorMsg('连续登录失败次数过多，当前 IP 已触发 15 分钟滑动窗口保护锁定。');
        } else if (err.status === 401) {
          const remaining =
            typeof details?.remainingAttempts === 'number' ? details.remainingAttempts : null;
          const locked = details?.locked === true;
          if (locked) {
            setLockSecondsLeft(900);
            setErrorMsg('密码错误次数已达上限，当前 IP 已被锁定 15 分钟。');
          } else if (remaining !== null) {
            setErrorMsg(`管理员密码错误，当前窗口还可尝试 ${remaining} 次。`);
          } else {
            setErrorMsg('管理员密码错误，请重试。');
          }
        } else {
          setErrorMsg(err.message);
        }
      } else {
        setErrorMsg('无法连接管理台接口，请检查网络或服务状态。');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#F7F8FA] flex flex-col items-center justify-center p-4">
      <div className="w-full max-w-md space-y-5">
        <div className="flex items-center gap-3">
          <BrandLogo size={40} className="shrink-0 shadow-xs rounded-lg" />
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-[#0F172A]">NodeCheck</h1>
            <p className="text-xs text-slate-500">
              节点检测平台 · <span className="text-slate-400 tabular-nums">{APP_VERSION}</span>
            </p>
          </div>
        </div>

        <Card>
          <CardContent className="p-6 space-y-5">
            <div>
              <h2 className="text-base font-semibold text-[#0F172A]">管理员登录</h2>
              <p className="text-xs text-slate-500 mt-1">
                首次部署请使用环境变量 <code className="font-mono-code">INIT_ADMIN_PASSWORD</code> 登录，进入后请在设置页修改密码。
              </p>
            </div>

            {lockSecondsLeft > 0 ? (
              <AlertBanner tone="danger" title="登录已临时锁定（429）">
                <div className="flex items-center gap-1.5 tabular-nums">
                  <ShieldAlert className="h-4 w-4 shrink-0" />
                  <span>请于 {formatCountdown(lockSecondsLeft)} 后再次尝试登录。</span>
                </div>
              </AlertBanner>
            ) : errorMsg ? (
              <AlertBanner tone="danger">{errorMsg}</AlertBanner>
            ) : null}

            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label
                  htmlFor="login-password"
                  className="block text-xs font-medium text-slate-700 mb-1.5"
                >
                  管理员密码
                </label>
                <div className="relative">
                  <Lock className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
                  <Input
                    id="login-password"
                    type="password"
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    disabled={submitting || lockSecondsLeft > 0}
                    placeholder="输入管理员密码"
                    className="pl-9"
                    autoFocus
                  />
                </div>
              </div>

              <Button
                type="submit"
                variant="primary"
                className="w-full"
                disabled={submitting || lockSecondsLeft > 0 || password.length === 0}
              >
                {lockSecondsLeft > 0
                  ? `已锁定（${formatCountdown(lockSecondsLeft)}）`
                  : submitting
                    ? '正在验证...'
                    : '登录控制台'}
              </Button>
            </form>
          </CardContent>
        </Card>

        <p className="text-center text-[11px] text-slate-400">
          HttpOnly 会话 Cookie · PBKDF2-SHA256 哈希 · 同源 CSRF 防护
        </p>
      </div>
    </div>
  );
}
