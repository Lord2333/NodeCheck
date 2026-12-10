import { APP_VERSION } from '@nodecheck/shared';
import {
  Bell,
  CalendarClock,
  ChevronDown,
  ChevronRight,
  History as HistoryIcon,
  LayoutDashboard,
  LogOut,
  Menu,
  Server,
  Settings as SettingsIcon,
  ShieldAlert,
  X,
} from 'lucide-react';
import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import { BrandLogo } from './components/BrandLogo';
import { Button } from './components/ui/primitives';
import { api, subscribeUnauthorized, type AuthMeData, type SystemUpdateCheckData } from './lib/api';
import {
  resolveSettingsSection,
  SETTINGS_SUB_ITEMS,
  type SettingsSection,
} from './lib/settings-sections';
import { LoginPage } from './pages/Login';

export { SETTINGS_SUB_ITEMS, type SettingsSection };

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

const PRIMARY_NAV_ITEMS = [
  { path: '/', label: '总览', icon: LayoutDashboard },
  { path: '/nodes', label: '节点与订阅', icon: Server },
  { path: '/plans', label: '检测计划', icon: CalendarClock },
  { path: '/history', label: '检测历史', icon: HistoryIcon },
  { path: '/notifications', label: '通知告警', icon: Bell },
] as const;

function readLocation(): RouteLocation {
  return {
    pathname: window.location.pathname || '/',
    search: window.location.search || '',
  };
}

function isSettingsPath(pathname: string): boolean {
  return pathname === '/settings' || pathname.startsWith('/settings/');
}

function NewVersionBubble() {
  return (
    <span className="inline-flex items-center rounded-full bg-rose-500 px-1.5 py-0.5 text-[10px] font-medium leading-none text-white shrink-0">
      新版本
    </span>
  );
}

export function App() {
  const [auth, setAuth] = useState<AuthMeData | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<SystemUpdateCheckData | null>(null);
  const [updateLoading, setUpdateLoading] = useState(false);
  const [loc, setLoc] = useState<RouteLocation>(() => readLocation());
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [settingsMenuOpen, setSettingsMenuOpen] = useState<boolean>(() =>
    isSettingsPath(readLocation().pathname),
  );
  const scrollContainerRef = useRef<HTMLDivElement | null>(null);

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
      setUpdateInfo(null);
      setUpdateLoading(false);
    });
  }, [checkSession]);

  useEffect(() => {
    if (!auth) {
      setUpdateInfo(null);
      setUpdateLoading(false);
      return;
    }
    let cancelled = false;
    setUpdateLoading(true);
    api.settings
      .getUpdateStatus()
      .then((res) => {
        if (!cancelled) {
          setUpdateInfo(res);
        }
      })
      .catch(() => {
        // Non-blocking background check: silently degrade on error
      })
      .finally(() => {
        if (!cancelled) {
          setUpdateLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [auth]);

  useEffect(() => {
    const onPopState = () => setLoc(readLocation());
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    if (isSettingsPath(loc.pathname)) {
      setSettingsMenuOpen(true);
    }
  }, [loc.pathname]);

  useEffect(() => {
    if (scrollContainerRef.current) {
      scrollContainerRef.current.scrollTop = 0;
    }
  }, [loc.pathname]);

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
    setUpdateInfo(null);
    setUpdateLoading(false);
    setAuth(null);
  };

  if (!authChecked) {
    return (
      <div className="min-h-screen bg-[#F7F8FA] flex items-center justify-center">
        <div className="flex items-center gap-2.5 text-sm text-slate-500">
          <BrandLogo size={20} className="shrink-0 animate-pulse" />
          正在验证管理台会话...
        </div>
      </div>
    );
  }

  if (!auth) {
    return <LoginPage onLoggedIn={() => void checkSession()} />;
  }

  const hasSystemUpdate = updateInfo?.hasUpdate === true;
  const searchParams = new URLSearchParams(loc.search);
  const inSettings = isSettingsPath(loc.pathname);
  const activeSettingsSection: SettingsSection = inSettings
    ? resolveSettingsSection(loc.pathname)
    : 'providers';
  const currentPrimaryPath =
    !inSettings && PRIMARY_NAV_ITEMS.some((item) => item.path === loc.pathname)
      ? loc.pathname
      : inSettings
        ? '/settings'
        : '/';

  const handleDesktopSettingsClick = () => {
    if (!inSettings) {
      setSettingsMenuOpen(true);
      navigate('/settings/providers');
    } else {
      setSettingsMenuOpen((v) => !v);
    }
  };

  const handleMobileSettingsClick = () => {
    setSettingsMenuOpen((v) => !v);
  };

  const renderVersionIndicator = () =>
    hasSystemUpdate ? (
      <button
        type="button"
        onClick={() => navigate('/settings/security')}
        aria-label={`发现新版本 ${updateInfo?.latestVersion ?? ''}，前往系统更新`}
        title={`发现新版本 ${updateInfo?.latestVersion ?? ''}，点击查看`}
        className="relative inline-flex items-center tabular-nums shrink-0 text-[#0F172A] font-medium cursor-pointer hover:underline"
      >
        <span>{APP_VERSION}</span>
        <span
          data-testid="version-update-dot"
          aria-hidden="true"
          className="absolute -top-0.5 -right-1.5 h-1.5 w-1.5 rounded-full bg-rose-500"
        />
      </button>
    ) : (
      <span className="tabular-nums shrink-0">{APP_VERSION}</span>
    );

  const renderPage = () => {
    const content = (() => {
      if (inSettings) {
        return (
          <SettingsPage
            section={activeSettingsSection}
            onPasswordChanged={() => setAuth(null)}
            updateInfo={updateInfo}
            updateLoading={updateLoading}
            skipInitialUpdateFetch
            onUpdateInfoChange={setUpdateInfo}
          />
        );
      }
      switch (currentPrimaryPath) {
        case '/nodes':
          return (
            <NodesPage key={loc.search} initialStatusFilter={searchParams.get('status') ?? ''} />
          );
        case '/plans':
          return (
            <PlansPage
              key={loc.search}
              initialOpenCalculator={searchParams.get('calculator') === '1'}
            />
          );
        case '/history':
          return (
            <HistoryPage key={loc.search} initialBatchId={searchParams.get('batchId') ?? ''} />
          );
        case '/notifications':
          return <NotificationsPage />;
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
    <div
      data-testid="app-shell"
      className="h-screen supports-[height:100dvh]:h-dvh overflow-hidden bg-[#F7F8FA] text-[#0F172A] flex flex-col lg:flex-row"
    >
      {/* Desktop Sidebar (permanently pinned) */}
      <aside className="hidden lg:flex lg:w-56 lg:shrink-0 lg:flex-col h-full border-r border-[#E2E8F0] bg-white">
        <div className="shrink-0 flex items-center gap-2.5 px-4 h-14 border-b border-[#E2E8F0]">
          <BrandLogo size={28} className="shrink-0" />
          <div className="min-w-0 flex-1">
            <div className="text-sm font-semibold tracking-tight text-[#0F172A]">NodeCheck</div>
            <div className="flex items-center justify-between gap-2 text-[10px] text-slate-400">
              <span className="truncate">节点检测平台</span>
              {renderVersionIndicator()}
            </div>
          </div>
        </div>

        <nav className="flex-1 overflow-y-auto p-2.5 space-y-0.5" aria-label="主导航">
          {PRIMARY_NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = currentPrimaryPath === item.path;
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

          {/* Expandable 系统设置 parent + level-2 submenu */}
          <div className="pt-0.5">
            <button
              type="button"
              onClick={handleDesktopSettingsClick}
              aria-expanded={settingsMenuOpen}
              className={`w-full flex items-center justify-between gap-2 rounded-md px-3 py-2 text-xs font-medium transition-colors cursor-pointer ${
                inSettings
                  ? 'bg-blue-50/70 text-[#1D4ED8]'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-[#0F172A]'
              }`}
            >
              <span className="flex items-center gap-2.5 min-w-0">
                <SettingsIcon className="h-4 w-4 shrink-0" />
                <span className="truncate">系统设置</span>
                {hasSystemUpdate ? <NewVersionBubble /> : null}
              </span>
              {settingsMenuOpen ? (
                <ChevronDown className="h-3.5 w-3.5 shrink-0 opacity-70" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 shrink-0 opacity-70" />
              )}
            </button>

            {settingsMenuOpen ? (
              <div className="mt-1 border-l border-slate-200 ml-5 pl-2.5 space-y-0.5">
                {SETTINGS_SUB_ITEMS.map((sub) => {
                  const subActive = inSettings && activeSettingsSection === sub.section;
                  return (
                    <button
                      key={sub.path}
                      type="button"
                      onClick={() => navigate(sub.path)}
                      aria-current={subActive ? 'page' : undefined}
                      className={`w-full flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs transition-colors cursor-pointer ${
                        subActive
                          ? 'bg-blue-50 text-[#1D4ED8] font-medium'
                          : 'text-slate-600 hover:bg-slate-100 hover:text-[#0F172A]'
                      }`}
                    >
                      <span>{sub.label}</span>
                      {hasSystemUpdate && sub.section === 'security' ? <NewVersionBubble /> : null}
                    </button>
                  );
                })}
              </div>
            ) : null}
          </div>
        </nav>

        <div className="shrink-0 border-t border-[#E2E8F0] p-3 space-y-2">
          <div className="px-1 text-[11px] text-slate-500 truncate">
            操作员：<span className="font-medium text-[#0F172A]">{auth.actor}</span>
          </div>
          <Button variant="outline" size="xs" className="w-full" onClick={handleLogout}>
            <LogOut className="h-3.5 w-3.5" />
            退出登录
          </Button>
        </div>
      </aside>

      {/* Right Column: Pinned Top Chrome + Dedicated Scrollable Content */}
      <div className="flex-1 flex flex-col min-w-0 min-h-0 overflow-hidden">
        {/* Pinned Top Chrome (NEVER scrolls away) */}
        <div className="shrink-0 z-30 relative">
          {/* Mobile Header */}
          <header className="lg:hidden relative z-30 flex items-center justify-between h-14 px-4 border-b border-[#E2E8F0] bg-white">
            <div className="flex items-center gap-2 min-w-0">
              <BrandLogo size={28} className="shrink-0" />
              <div className="min-w-0">
                <div className="text-sm font-semibold leading-tight text-[#0F172A]">NodeCheck</div>
                <div className="flex items-center gap-1.5 text-[10px] leading-tight text-slate-400">
                  <span className="truncate">节点检测平台</span>
                  {renderVersionIndicator()}
                </div>
              </div>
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

          {/* Mobile Expandable Nav Menu Overlay */}
          {mobileMenuOpen ? (
            <>
              <div
                className="lg:hidden fixed inset-0 top-14 z-30 bg-slate-900/20"
                aria-hidden="true"
                onClick={() => setMobileMenuOpen(false)}
              />
              <div
                data-testid="mobile-nav-menu"
                className="lg:hidden absolute inset-x-0 top-14 z-40 max-h-[calc(100dvh-3.5rem)] overflow-y-auto border-b border-[#E2E8F0] bg-white px-3 py-2.5 space-y-1 shadow-lg"
              >
                {PRIMARY_NAV_ITEMS.map((item) => {
                  const Icon = item.icon;
                  const active = currentPrimaryPath === item.path;
                  return (
                    <button
                      key={item.path}
                      type="button"
                      onClick={() => navigate(item.path)}
                      aria-current={active ? 'page' : undefined}
                      className={`w-full flex items-center gap-2.5 rounded-md px-3 py-2 text-xs font-medium cursor-pointer ${
                        active ? 'bg-blue-50 text-[#1D4ED8]' : 'text-slate-700 hover:bg-slate-50'
                      }`}
                    >
                      <Icon className="h-4 w-4 shrink-0" />
                      <span>{item.label}</span>
                    </button>
                  );
                })}

                <div className="pt-0.5">
                  <button
                    type="button"
                    onClick={handleMobileSettingsClick}
                    aria-expanded={settingsMenuOpen}
                    className={`w-full flex items-center justify-between gap-2 rounded-md px-3 py-2 text-xs font-medium cursor-pointer ${
                      inSettings ? 'bg-blue-50/70 text-[#1D4ED8]' : 'text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <SettingsIcon className="h-4 w-4 shrink-0" />
                      <span className="truncate">系统设置</span>
                      {hasSystemUpdate ? <NewVersionBubble /> : null}
                    </span>
                    {settingsMenuOpen ? (
                      <ChevronDown className="h-3.5 w-3.5 shrink-0 opacity-70" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5 shrink-0 opacity-70" />
                    )}
                  </button>

                  {settingsMenuOpen ? (
                    <div className="mt-1 border-l border-slate-200 ml-5 pl-2.5 space-y-0.5">
                      {SETTINGS_SUB_ITEMS.map((sub) => {
                        const subActive = inSettings && activeSettingsSection === sub.section;
                        return (
                          <button
                            key={sub.path}
                            type="button"
                            onClick={() => navigate(sub.path)}
                            aria-current={subActive ? 'page' : undefined}
                            className={`w-full flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs cursor-pointer ${
                              subActive
                                ? 'bg-blue-50 text-[#1D4ED8] font-medium'
                                : 'text-slate-600 hover:bg-slate-50'
                            }`}
                          >
                            <span>{sub.label}</span>
                            {hasSystemUpdate && sub.section === 'security' ? (
                              <NewVersionBubble />
                            ) : null}
                          </button>
                        );
                      })}
                    </div>
                  ) : null}
                </div>

                <div className="pt-2 border-t border-[#E2E8F0]">
                  <Button variant="outline" size="xs" className="w-full" onClick={handleLogout}>
                    <LogOut className="h-3.5 w-3.5" />
                    退出登录（{auth.actor}）
                  </Button>
                </div>
              </div>
            </>
          ) : null}

          {/* Pinned Initial Password Warning Banner */}
          {auth.mustChangePassword ? (
            <div
              data-testid="pinned-password-banner"
              className="shrink-0 border-b border-amber-200 bg-amber-50 px-4 sm:px-6 py-2 flex flex-wrap items-center justify-between gap-2 text-xs text-amber-900"
            >
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-amber-600 shrink-0" />
                <span>
                  当前仍在使用环境变量初始密码（INIT_ADMIN_PASSWORD），建议尽快修改为独立强密码。
                </span>
              </div>
              <Button variant="outline" size="xs" onClick={() => navigate('/settings/security')}>
                前往设置页改密
              </Button>
            </div>
          ) : null}
        </div>

        {/* Dedicated Independent Scroll Container */}
        <div
          ref={scrollContainerRef}
          className="flex-1 min-h-0 overflow-y-auto"
          data-testid="main-scroll-container"
        >
          <main className="mx-auto w-full max-w-[1440px] px-4 sm:px-6 py-5">{renderPage()}</main>
        </div>
      </div>
    </div>
  );
}

export default App;
