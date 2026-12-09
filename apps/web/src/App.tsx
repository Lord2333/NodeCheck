import {
  Bell,
  CalendarClock,
  History as HistoryIcon,
  LayoutDashboard,
  LogOut,
  Menu,
  Radio,
  Server,
  Settings as SettingsIcon,
  ShieldAlert,
  X,
} from 'lucide-react';
import { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import { Button } from './components/ui/primitives';
import { api, subscribeUnauthorized, type AuthMeData } from './lib/api';
import { LoginPage } from './pages/Login';

const DashboardPage = lazy(() =>
  import('./pages/Dashboard').then((m) => ({ default: m.DashboardPage })),
);
const NodesPage = lazy(() => import('./pages/Nodes').then((m) => ({ default: m.NodesPage })));
const PlansPage = lazy(() => import('./pages/Plans').then((m) => ({ default: m.PlansPage })));
const HistoryPage = lazy(() =>
  import('./pages/History').then((m) => ({ default: m.HistoryPage })),
);
const NotificationsPage = lazy(() =>
  import('./pages/Notifications').then((m) => ({ default: m.NotificationsPage })),
);
const SettingsPage = lazy(() =>
  import('./pages/Settings').then((m) => ({ default: m.SettingsPage })),
);

interface RouteLocation {
  pathname: string;
  search: string;
}

const NAV_ITEMS = [
  { path: '/', label: '总览', icon: LayoutDashboard },
  { path: '/nodes', label: '节点与订阅', icon: Server },
  { path: '/plans', label: '检测计划', icon: CalendarClock },
  { path: '/history', label: '检测历史', icon: HistoryIcon },
  { path: '/notifications', label: '通知告警', icon: Bell },
  { path: '/settings', label: '系统设置', icon: SettingsIcon },
] as const;

function readLocation(): RouteLocation {
  return {
    pathname: window.location.pathname || '/',
    search: window.location.search || '',
  };
}

export function App() {
  const [auth, setAuth] = useState<AuthMeData | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [loc, setLoc] = useState<RouteLocation>(() => readLocation());
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const checkSession = useCallback(async () => {
    try {
      const me = await api.auth.me();
      setAuth(me);
    } catch {
      setAuth(null);
    } finally {
      setAuthChecked(true);
    }
  }, []);

  useEffect(() => {
    void checkSession();
    return subscribeUnauthorized(() => {
      setAuth(null);
    });
  }, [checkSession]);

  useEffect(() => {
    const onPopState = () => setLoc(readLocation());
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const navigate = useCallback((to: string) => {
    const url = new URL(to, window.location.origin);
    window.history.pushState({}, '', `${url.pathname}${url.search}`);
    setLoc({ pathname: url.pathname, search: url.search });
    setMobileMenuOpen(false);
  }, []);

  const handleLogout = async () => {
    try {
      await api.auth.logout();
    } catch {
      // Ignore network errors on logout and clear local auth state
    }
    setAuth(null);
  };

  if (!authChecked) {
    return (
      <div className="min-h-screen bg-[#F7F8FA] flex items-center justify-center">
        <div className="flex items-center gap-2.5 text-sm text-slate-500">
          <Radio className="h-4 w-4 text-[#1D4ED8] animate-pulse" />
          正在验证管理台会话...
        </div>
      </div>
    );
  }

  if (!auth) {
    return <LoginPage onLoggedIn={() => void checkSession()} />;
  }

  const searchParams = new URLSearchParams(loc.search);
  const currentPath = NAV_ITEMS.some((item) => item.path === loc.pathname) ? loc.pathname : '/';

  const renderPage = () => {
    const content = (() => {
      switch (currentPath) {
        case '/nodes':
          return (
            <NodesPage key={loc.search} initialStatusFilter={searchParams.get('status') ?? ''} />
          );
        case '/plans':
          return <PlansPage />;
        case '/history':
          return (
            <HistoryPage key={loc.search} initialBatchId={searchParams.get('batchId') ?? ''} />
          );
        case '/notifications':
          return <NotificationsPage />;
        case '/settings':
          return <SettingsPage onPasswordChanged={() => setAuth(null)} />;
        case '/':
        default:
          return <DashboardPage onNavigate={navigate} />;
      }
    })();

    return (
      <Suspense
        fallback={
          <div className="py-12 text-center text-xs text-slate-500">正在加载页面模块...</div>
        }
      >
        {content}
      </Suspense>
    );
  };

  return (
    <div className="min-h-screen bg-[#F7F8FA] text-[#0F172A] flex flex-col lg:flex-row">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-56 lg:flex-col lg:fixed lg:inset-y-0 border-r border-[#E2E8F0] bg-white">
        <div className="flex items-center gap-2.5 px-4 h-14 border-b border-[#E2E8F0]">
          <div className="flex h-7 w-7 items-center justify-center rounded-md bg-[#1D4ED8] text-white">
            <Radio className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-semibold tracking-tight text-[#0F172A]">NodeCheck</div>
            <div className="text-[10px] text-slate-400">可用性巡检台</div>
          </div>
        </div>

        <nav className="flex-1 p-2.5 space-y-0.5" aria-label="主导航">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = currentPath === item.path;
            return (
              <button
                key={item.path}
                type="button"
                onClick={() => navigate(item.path)}
                aria-current={active ? 'page' : undefined}
                className={`w-full flex items-center gap-2.5 rounded-md px-3 py-2 text-xs font-medium transition-colors cursor-pointer ${
                  active
                    ? 'bg-blue-50 text-[#1D4ED8]'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-[#0F172A]'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-[#E2E8F0] p-3 space-y-2">
          <div className="px-1 text-[11px] text-slate-500 truncate">
            操作员：<span className="font-medium text-[#0F172A]">{auth.actor}</span>
          </div>
          <Button variant="outline" size="xs" className="w-full" onClick={handleLogout}>
            <LogOut className="h-3.5 w-3.5" />
            退出登录
          </Button>
        </div>
      </aside>

      {/* Mobile Header */}
      <header className="lg:hidden sticky top-0 z-30 flex items-center justify-between h-13 px-4 border-b border-[#E2E8F0] bg-white">
        <div className="flex items-center gap-2">
          <div className="flex h-7 w-7 items-center justify-center rounded-md bg-[#1D4ED8] text-white">
            <Radio className="h-4 w-4" />
          </div>
          <span className="text-sm font-semibold text-[#0F172A]">NodeCheck</span>
        </div>
        <Button
          variant="ghost"
          size="xs"
          onClick={() => setMobileMenuOpen((v) => !v)}
          aria-label="切换导航菜单"
        >
          {mobileMenuOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
        </Button>
      </header>

      {mobileMenuOpen ? (
        <div className="lg:hidden border-b border-[#E2E8F0] bg-white px-3 py-2 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = currentPath === item.path;
            return (
              <button
                key={item.path}
                type="button"
                onClick={() => navigate(item.path)}
                className={`w-full flex items-center gap-2.5 rounded-md px-3 py-2 text-xs font-medium ${
                  active ? 'bg-blue-50 text-[#1D4ED8]' : 'text-slate-700'
                }`}
              >
                <Icon className="h-4 w-4" />
                <span>{item.label}</span>
              </button>
            );
          })}
          <div className="pt-2 border-t border-[#E2E8F0]">
            <Button variant="outline" size="xs" className="w-full" onClick={handleLogout}>
              <LogOut className="h-3.5 w-3.5" />
              退出登录（{auth.actor}）
            </Button>
          </div>
        </div>
      ) : null}

      {/* Main Content Shell */}
      <div className="flex-1 lg:pl-56 flex flex-col min-w-0">
        {auth.mustChangePassword ? (
          <div className="border-b border-amber-200 bg-amber-50 px-4 sm:px-6 py-2 flex flex-wrap items-center justify-between gap-2 text-xs text-amber-900">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-amber-600 shrink-0" />
              <span>
                当前仍在使用环境变量初始密码（INIT_ADMIN_PASSWORD），建议尽快修改为独立强密码。
              </span>
            </div>
            <Button variant="outline" size="xs" onClick={() => navigate('/settings')}>
              前往设置页改密
            </Button>
          </div>
        ) : null}

        <main className="flex-1 mx-auto w-full max-w-[1440px] px-4 sm:px-6 py-5">
          {renderPage()}
        </main>
      </div>
    </div>
  );
}

export default App;
