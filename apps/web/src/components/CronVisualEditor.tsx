import { CalendarClock, Clock } from 'lucide-react';
import { useEffect, useState } from 'react';
import { api, ApiClientError } from '../lib/api';
import { COMMON_TIMEZONES, formatDateTime } from '../lib/utils';
import { AlertBanner, Input, Select } from './ui/primitives';

export type VisualScheduleMode = 'interval_min' | 'interval_hour' | 'daily' | 'weekly' | 'custom';

export interface CronVisualEditorProps {
  cronExpr: string;
  timezone: string;
  onChangeCron: (cronExpr: string, visualSchedule: Record<string, unknown> | null) => void;
  onChangeTimezone: (timezone: string) => void;
}

const WEEKDAYS = [
  { value: 1, label: '周一' },
  { value: 2, label: '周二' },
  { value: 3, label: '周三' },
  { value: 4, label: '周四' },
  { value: 5, label: '周五' },
  { value: 6, label: '周六' },
  { value: 0, label: '周日' },
] as const;

interface ParsedVisual {
  mode: VisualScheduleMode;
  everyMin: number;
  everyHour: number;
  minute: number;
  hour: number;
  daysOfWeek: number[];
}

function parseCronToVisual(expr: string): ParsedVisual {
  const fallback: ParsedVisual = {
    mode: 'custom',
    everyMin: 30,
    everyHour: 2,
    minute: 0,
    hour: 8,
    daysOfWeek: [1, 3, 5],
  };

  const parts = expr.trim().split(/\s+/);
  if (parts.length !== 5) return fallback;
  const [minPart, hourPart, domPart, monPart, dowPart] = parts as [
    string,
    string,
    string,
    string,
    string,
  ];

  if (domPart === '*' && monPart === '*' && dowPart === '*') {
    const minStep = /^\*\/(\d+)$/.exec(minPart);
    if (minStep && hourPart === '*') {
      const n = Number.parseInt(minStep[1]!, 10);
      if (n >= 1 && n <= 59) {
        return { ...fallback, mode: 'interval_min', everyMin: n };
      }
    }
    const hourStep = /^\*\/(\d+)$/.exec(hourPart);
    if (hourStep && /^\d+$/.test(minPart)) {
      const h = Number.parseInt(hourStep[1]!, 10);
      const m = Number.parseInt(minPart, 10);
      if (h >= 1 && h <= 23 && m >= 0 && m <= 59) {
        return { ...fallback, mode: 'interval_hour', everyHour: h, minute: m };
      }
    }
    if (/^\d+$/.test(minPart) && /^\d+$/.test(hourPart)) {
      const m = Number.parseInt(minPart, 10);
      const h = Number.parseInt(hourPart, 10);
      if (h >= 0 && h <= 23 && m >= 0 && m <= 59) {
        return { ...fallback, mode: 'daily', hour: h, minute: m };
      }
    }
  }

  if (
    domPart === '*' &&
    monPart === '*' &&
    /^\d+$/.test(minPart) &&
    /^\d+$/.test(hourPart) &&
    /^[0-6](,[0-6])*$/.test(dowPart)
  ) {
    const m = Number.parseInt(minPart, 10);
    const h = Number.parseInt(hourPart, 10);
    const days = [...new Set(dowPart.split(',').map((d) => Number.parseInt(d, 10)))];
    if (h >= 0 && h <= 23 && m >= 0 && m <= 59 && days.length > 0) {
      return { ...fallback, mode: 'weekly', hour: h, minute: m, daysOfWeek: days };
    }
  }

  return fallback;
}

function buildCronFromVisual(v: ParsedVisual): string {
  const m = Math.max(0, Math.min(59, Math.round(v.minute)));
  const h = Math.max(0, Math.min(23, Math.round(v.hour)));
  switch (v.mode) {
    case 'interval_min': {
      const step = Math.max(1, Math.min(59, Math.round(v.everyMin)));
      return `*/${step} * * * *`;
    }
    case 'interval_hour': {
      const step = Math.max(1, Math.min(23, Math.round(v.everyHour)));
      return `${m} */${step} * * *`;
    }
    case 'daily':
      return `${m} ${h} * * *`;
    case 'weekly': {
      const days = v.daysOfWeek.length > 0 ? [...new Set(v.daysOfWeek)].sort((a, b) => a - b) : [1];
      return `${m} ${h} * * ${days.join(',')}`;
    }
    case 'custom':
    default:
      return '0 */2 * * *';
  }
}

export function CronVisualEditor({
  cronExpr,
  timezone,
  onChangeCron,
  onChangeTimezone,
}: CronVisualEditorProps) {
  const [visual, setVisual] = useState<ParsedVisual>(() => parseCronToVisual(cronExpr));
  const [nextRuns, setNextRuns] = useState<string[]>([]);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);

  useEffect(() => {
    setVisual((prev) => {
      const parsed = parseCronToVisual(cronExpr);
      if (parsed.mode === 'custom' && prev.mode === 'custom') {
        return prev;
      }
      return parsed;
    });
  }, [cronExpr]);

  useEffect(() => {
    const trimmed = cronExpr.trim();
    if (!trimmed) {
      setNextRuns([]);
      setPreviewError('请输入 5 段 Cron 表达式');
      setPreviewLoading(false);
      return;
    }

    let cancelled = false;
    const timer = window.setTimeout(() => {
      if (cancelled) return;
      setPreviewLoading(true);
      setPreviewError(null);
      api.plans
        .previewCron({ cronExpr: trimmed, timezone, count: 5 })
        .then((res) => {
          if (!cancelled) {
            setNextRuns(res.nextRuns);
            setPreviewError(null);
          }
        })
        .catch((err) => {
          if (!cancelled) {
            setNextRuns([]);
            setPreviewError(err instanceof ApiClientError ? err.message : '无法解析 Cron 表达式');
          }
        })
        .finally(() => {
          if (!cancelled) setPreviewLoading(false);
        });
    }, 220);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [cronExpr, timezone]);

  const applyVisual = (next: ParsedVisual) => {
    setVisual(next);
    if (next.mode !== 'custom') {
      const expr = buildCronFromVisual(next);
      onChangeCron(expr, { ...next });
    }
  };

  const toggleWeekday = (day: number) => {
    const exists = visual.daysOfWeek.includes(day);
    const nextDays = exists
      ? visual.daysOfWeek.length > 1
        ? visual.daysOfWeek.filter((d) => d !== day)
        : visual.daysOfWeek
      : [...visual.daysOfWeek, day];
    applyVisual({ ...visual, mode: 'weekly', daysOfWeek: nextDays });
  };

  return (
    <div className="space-y-3 rounded-lg border border-[#E2E8F0] bg-slate-50/60 p-3.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-semibold text-[#0F172A] flex items-center gap-1.5">
          <CalendarClock className="h-3.5 w-3.5 text-[#1D4ED8]" />
          可视化调度与 5 段 Cron 双向编辑
        </span>
      </div>

      {/* Visual mode selector */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
        <div>
          <label htmlFor="cron-visual-mode" className="block text-xs text-slate-600 mb-1">
            周期模式
          </label>
          <Select
            id="cron-visual-mode"
            value={visual.mode}
            onChange={(e) => {
              const mode = e.target.value as VisualScheduleMode;
              if (mode === 'custom') {
                setVisual((v) => ({ ...v, mode: 'custom' }));
              } else {
                applyVisual({ ...visual, mode });
              }
            }}
          >
            <option value="interval_hour">按小时间隔（推荐零成本）</option>
            <option value="interval_min">按分钟间隔</option>
            <option value="daily">每天固定时刻</option>
            <option value="weekly">每周指定星期</option>
            <option value="custom">自定义 5 段 Cron</option>
          </Select>
        </div>

        {visual.mode === 'interval_min' ? (
          <div>
            <label htmlFor="cron-every-min" className="block text-xs text-slate-600 mb-1">
              每隔 N 分钟（1–59）
            </label>
            <Input
              id="cron-every-min"
              type="number"
              min={1}
              max={59}
              value={visual.everyMin}
              onChange={(e) =>
                applyVisual({
                  ...visual,
                  mode: 'interval_min',
                  everyMin: Number(e.target.value) || 15,
                })
              }
              className="tabular-nums"
            />
          </div>
        ) : null}

        {visual.mode === 'interval_hour' ? (
          <>
            <div>
              <label htmlFor="cron-every-hour" className="block text-xs text-slate-600 mb-1">
                每隔 N 小时（1–23）
              </label>
              <Input
                id="cron-every-hour"
                type="number"
                min={1}
                max={23}
                value={visual.everyHour}
                onChange={(e) =>
                  applyVisual({
                    ...visual,
                    mode: 'interval_hour',
                    everyHour: Number(e.target.value) || 2,
                  })
                }
                className="tabular-nums"
              />
            </div>
            <div>
              <label htmlFor="cron-hour-min" className="block text-xs text-slate-600 mb-1">
                触发分钟（0–59）
              </label>
              <Input
                id="cron-hour-min"
                type="number"
                min={0}
                max={59}
                value={visual.minute}
                onChange={(e) =>
                  applyVisual({
                    ...visual,
                    mode: 'interval_hour',
                    minute: Number(e.target.value) || 0,
                  })
                }
                className="tabular-nums"
              />
            </div>
          </>
        ) : null}

        {visual.mode === 'daily' || visual.mode === 'weekly' ? (
          <>
            <div>
              <label htmlFor="cron-fixed-hour" className="block text-xs text-slate-600 mb-1">
                小时（0–23）
              </label>
              <Input
                id="cron-fixed-hour"
                type="number"
                min={0}
                max={23}
                value={visual.hour}
                onChange={(e) =>
                  applyVisual({ ...visual, hour: Number(e.target.value) || 0 })
                }
                className="tabular-nums"
              />
            </div>
            <div>
              <label htmlFor="cron-fixed-min" className="block text-xs text-slate-600 mb-1">
                分钟（0–59）
              </label>
              <Input
                id="cron-fixed-min"
                type="number"
                min={0}
                max={59}
                value={visual.minute}
                onChange={(e) =>
                  applyVisual({ ...visual, minute: Number(e.target.value) || 0 })
                }
                className="tabular-nums"
              />
            </div>
          </>
        ) : null}
      </div>

      {visual.mode === 'weekly' ? (
        <div className="flex flex-wrap gap-1.5">
          {WEEKDAYS.map((wd) => {
            const active = visual.daysOfWeek.includes(wd.value);
            return (
              <button
                key={wd.value}
                type="button"
                onClick={() => toggleWeekday(wd.value)}
                className={`rounded-md border px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors ${
                  active
                    ? 'border-[#1D4ED8] bg-blue-50 text-[#1D4ED8]'
                    : 'border-[#E2E8F0] bg-white text-slate-600 hover:bg-slate-100'
                }`}
              >
                {wd.label}
              </button>
            );
          })}
        </div>
      ) : null}

      {/* Raw 5-field Cron + IANA Timezone */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
        <div>
          <label htmlFor="cron-raw-expr" className="block text-xs text-slate-600 mb-1">
            5 段 Cron 表达式（分 时 日 月 周）
          </label>
          <Input
            id="cron-raw-expr"
            value={cronExpr}
            onChange={(e) => {
              const raw = e.target.value;
              const synced = parseCronToVisual(raw);
              setVisual(synced);
              onChangeCron(raw, synced.mode === 'custom' ? null : { ...synced });
            }}
            placeholder="0 */2 * * *"
            className="font-mono-code"
          />
        </div>

        <div>
          <label htmlFor="cron-timezone" className="block text-xs text-slate-600 mb-1">
            IANA 时区
          </label>
          <Select
            id="cron-timezone"
            value={COMMON_TIMEZONES.includes(timezone) ? timezone : 'Asia/Shanghai'}
            onChange={(e) => onChangeTimezone(e.target.value)}
          >
            {COMMON_TIMEZONES.map((tz) => (
              <option key={tz} value={tz}>
                {tz}
              </option>
            ))}
          </Select>
        </div>
      </div>

      {/* Live 5 upcoming runs preview */}
      <div className="rounded-md border border-[#E2E8F0] bg-white px-3 py-2.5 space-y-1.5">
        <div className="flex items-center justify-between text-xs">
          <span className="font-medium text-slate-700 flex items-center gap-1.5">
            <Clock className="h-3.5 w-3.5 text-slate-400" />
            未来 5 次执行预览（{timezone}）
          </span>
          {previewLoading ? <span className="text-[11px] text-slate-400">计算中...</span> : null}
        </div>
        {previewError ? (
          <AlertBanner tone="danger">{previewError}</AlertBanner>
        ) : nextRuns.length > 0 ? (
          <ol className="space-y-1 text-xs tabular-nums">
            {nextRuns.map((iso, idx) => (
              <li key={iso} className="flex items-center justify-between text-slate-700">
                <span>
                  <span className="text-slate-400 mr-2">#{idx + 1}</span>
                  {formatDateTime(iso, timezone)}
                </span>
                <span className="font-mono-code text-[11px] text-slate-400">{iso}</span>
              </li>
            ))}
          </ol>
        ) : (
          <div className="text-xs text-slate-400">暂无预览结果</div>
        )}
      </div>
    </div>
  );
}
