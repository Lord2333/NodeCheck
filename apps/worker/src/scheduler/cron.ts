export type CronValidationResult = { valid: true } | { valid: false; error: string };

interface ParsedCron {
  minutes: number[];
  hours: number[];
  daysOfMonth: number[];
  months: number[];
  daysOfWeek: number[];
  minuteSet: Set<number>;
  hourSet: Set<number>;
  domSet: Set<number>;
  monthSet: Set<number>;
  dowSet: Set<number>;
  domRestricted: boolean;
  dowRestricted: boolean;
}

interface ZonedParts {
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
  second: number;
}

const MONTH_ALIASES: Readonly<Record<string, number>> = {
  JAN: 1,
  FEB: 2,
  MAR: 3,
  APR: 4,
  MAY: 5,
  JUN: 6,
  JUL: 7,
  AUG: 8,
  SEP: 9,
  OCT: 10,
  NOV: 11,
  DEC: 12,
};

const DOW_ALIASES: Readonly<Record<string, number>> = {
  SUN: 0,
  MON: 1,
  TUE: 2,
  WED: 3,
  THU: 4,
  FRI: 5,
  SAT: 6,
};

const MAX_DAYS_IN_MONTH: Readonly<Record<number, number>> = {
  1: 31,
  2: 29,
  3: 31,
  4: 30,
  5: 31,
  6: 30,
  7: 31,
  8: 31,
  9: 30,
  10: 31,
  11: 30,
  12: 31,
};

const FORMATTER_CACHE = new Map<string, Intl.DateTimeFormat>();
const MAX_SEARCH_YEARS = 8;
const MAX_SEARCH_ITERATIONS = 50_000;
const THREE_HOURS_MS = 3 * 60 * 60 * 1000;

function getFormatter(timezone: string): Intl.DateTimeFormat {
  const tz = timezone.trim();
  if (tz.length === 0) {
    throw new Error('Invalid IANA timezone: empty string');
  }
  let fmt = FORMATTER_CACHE.get(tz);
  if (!fmt) {
    try {
      fmt = new Intl.DateTimeFormat('en-US', {
        timeZone: tz,
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hourCycle: 'h23',
      });
    } catch (err) {
      throw new Error(`Invalid IANA timezone: ${tz}`, { cause: err });
    }
    FORMATTER_CACHE.set(tz, fmt);
  }
  return fmt;
}

function getZonedParts(utcMs: number, fmt: Intl.DateTimeFormat): ZonedParts {
  const parts = fmt.formatToParts(new Date(utcMs));
  let year = 0;
  let month = 0;
  let day = 0;
  let hour = 0;
  let minute = 0;
  let second = 0;

  for (const part of parts) {
    if (part.type === 'year') year = Number.parseInt(part.value, 10);
    else if (part.type === 'month') month = Number.parseInt(part.value, 10);
    else if (part.type === 'day') day = Number.parseInt(part.value, 10);
    else if (part.type === 'hour') hour = Number.parseInt(part.value, 10);
    else if (part.type === 'minute') minute = Number.parseInt(part.value, 10);
    else if (part.type === 'second') second = Number.parseInt(part.value, 10);
  }

  // Defensive guard if any runtime formats midnight as 24
  if (hour === 24) {
    hour = 0;
  }

  return { year, month, day, hour, minute, second };
}

function getOffsetMs(utcMs: number, fmt: Intl.DateTimeFormat): number {
  const floored = Math.floor(utcMs / 1000) * 1000;
  const p = getZonedParts(floored, fmt);
  const localAsUtc = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second, 0);
  return localAsUtc - floored;
}

function matchesWallClock(
  utcMs: number,
  fmt: Intl.DateTimeFormat,
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
): boolean {
  const p = getZonedParts(utcMs, fmt);
  return (
    p.year === year &&
    p.month === month &&
    p.day === day &&
    p.hour === hour &&
    p.minute === minute &&
    p.second === 0
  );
}

/**
 * Resolves a local wall-clock tuple (Y, M, D, h, m) in an IANA timezone to its FIRST
 * matching UTC millisecond timestamp, or `null` if that wall-clock minute was skipped
 * during a spring-forward DST transition.
 */
function resolveFirstWallClockUtcMs(
  fmt: Intl.DateTimeFormat,
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
): number | null {
  const targetAsUtc = Date.UTC(year, month - 1, day, hour, minute, 0, 0);

  // Two-step initial approximation handles offsets up to +/-14h cleanly
  const off0 = getOffsetMs(targetAsUtc, fmt);
  const approx0 = targetAsUtc - off0;
  const off1 = getOffsetMs(approx0, fmt);
  const approx1 = targetAsUtc - off1;

  // Probe before, at, and after approx1 by 3 hours to catch every DST transition
  // (including 30m, 1h, and 2h shifts in both hemispheres) and pick the earliest match.
  const candidates = new Set<number>([
    targetAsUtc - getOffsetMs(approx1 - THREE_HOURS_MS, fmt),
    targetAsUtc - getOffsetMs(approx1, fmt),
    targetAsUtc - getOffsetMs(approx1 + THREE_HOURS_MS, fmt),
  ]);

  const sorted = [...candidates].sort((a, b) => a - b);
  for (const cand of sorted) {
    if (matchesWallClock(cand, fmt, year, month, day, hour, minute)) {
      return cand;
    }
  }
  return null;
}

function parseFieldAtom(
  token: string,
  min: number,
  max: number,
  aliases?: Readonly<Record<string, number>>,
): number {
  const trimmed = token.trim().toUpperCase();
  if (trimmed.length === 0) {
    throw new Error('Empty cron field value');
  }
  if (aliases && Object.prototype.hasOwnProperty.call(aliases, trimmed)) {
    return aliases[trimmed]!;
  }
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid cron token "${token}"`);
  }
  const value = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`Cron value ${value} out of range [${min}, ${max}]`);
  }
  return value;
}

function parseCronField(
  raw: string,
  min: number,
  max: number,
  opts: {
    aliases?: Readonly<Record<string, number>>;
    wrapSevenToZero?: boolean;
    stepMax?: number;
  } = {},
): number[] {
  if (raw.length === 0) {
    throw new Error('Empty cron field');
  }
  const values = new Set<number>();
  const segments = raw.split(',');

  for (const segment of segments) {
    if (segment.length === 0) {
      throw new Error(`Empty list item in cron field "${raw}"`);
    }

    const slashParts = segment.split('/');
    if (slashParts.length > 2) {
      throw new Error(`Invalid step syntax "${segment}"`);
    }

    const base = slashParts[0]!;
    let step = 1;
    if (slashParts.length === 2) {
      const stepStr = slashParts[1]!;
      if (!/^\d+$/.test(stepStr)) {
        throw new Error(`Invalid step value "${stepStr}" in "${segment}"`);
      }
      step = Number.parseInt(stepStr, 10);
      if (!Number.isSafeInteger(step) || step <= 0) {
        throw new Error(`Step must be >= 1 in "${segment}"`);
      }
    }

    let rangeStart: number;
    let rangeEnd: number;

    if (base === '*') {
      rangeStart = min;
      rangeEnd = opts.stepMax ?? max;
    } else if (base.includes('-')) {
      const bounds = base.split('-');
      if (bounds.length !== 2) {
        throw new Error(`Invalid range "${base}"`);
      }
      rangeStart = parseFieldAtom(bounds[0]!, min, max, opts.aliases);
      rangeEnd = parseFieldAtom(bounds[1]!, min, max, opts.aliases);
      if (rangeStart > rangeEnd) {
        throw new Error(`Range start ${rangeStart} exceeds end ${rangeEnd} in "${base}"`);
      }
    } else {
      const single = parseFieldAtom(base, min, max, opts.aliases);
      rangeStart = opts.wrapSevenToZero && single === 7 ? 0 : single;
      // Standard Vixie semantics: `a/step` steps from `a` through `stepMax ?? max`
      rangeEnd = slashParts.length === 2 ? (opts.stepMax ?? max) : rangeStart;
    }

    for (let v = rangeStart; v <= rangeEnd; v += step) {
      values.add(opts.wrapSevenToZero && v === 7 ? 0 : v);
    }
  }

  const sorted = [...values].sort((a, b) => a - b);
  if (sorted.length === 0) {
    throw new Error(`Cron field "${raw}" matched no values`);
  }
  return sorted;
}

function parseCron(cronExpr: string): ParsedCron {
  if (typeof cronExpr !== 'string') {
    throw new Error('Cron expression must be a string');
  }
  const fields = cronExpr.trim().split(/\s+/);
  if (fields.length !== 5 || fields[0] === '') {
    throw new Error(`Expected 5-field cron expression, got ${fields[0] === '' ? 0 : fields.length} fields`);
  }

  const [minRaw, hourRaw, domRaw, monthRaw, dowRaw] = fields as [
    string,
    string,
    string,
    string,
    string,
  ];

  const minutes = parseCronField(minRaw, 0, 59);
  const hours = parseCronField(hourRaw, 0, 23);
  const daysOfMonth = parseCronField(domRaw, 1, 31);
  const months = parseCronField(monthRaw, 1, 12, { aliases: MONTH_ALIASES });
  const daysOfWeek = parseCronField(dowRaw, 0, 7, {
    aliases: DOW_ALIASES,
    wrapSevenToZero: true,
    stepMax: 6,
  });

  const domRestricted = domRaw !== '*';
  const dowRestricted = dowRaw !== '*';

  // Catch impossible calendar combinations (e.g. `0 0 31 2 *`) immediately
  if (domRestricted && !dowRestricted) {
    let anyValidMonthDay = false;
    for (const m of months) {
      const maxDim = MAX_DAYS_IN_MONTH[m] ?? 31;
      if (daysOfMonth.some((d) => d <= maxDim)) {
        anyValidMonthDay = true;
        break;
      }
    }
    if (!anyValidMonthDay) {
      throw new Error(`Cron expression "${cronExpr}" matches no valid calendar date`);
    }
  }

  return {
    minutes,
    hours,
    daysOfMonth,
    months,
    daysOfWeek,
    minuteSet: new Set(minutes),
    hourSet: new Set(hours),
    domSet: new Set(daysOfMonth),
    monthSet: new Set(months),
    dowSet: new Set(daysOfWeek),
    domRestricted,
    dowRestricted,
  };
}

function daysInMonth(year: number, month: number): number {
  return new Date(Date.UTC(year, month, 0)).getUTCDate();
}

function dayOfWeekForDate(year: number, month: number, day: number): number {
  return new Date(Date.UTC(year, month - 1, day)).getUTCDay();
}

function matchesDay(parsed: ParsedCron, year: number, month: number, day: number): boolean {
  const domMatch = parsed.domSet.has(day);
  const dowMatch = parsed.dowSet.has(dayOfWeekForDate(year, month, day));
  if (parsed.domRestricted && parsed.dowRestricted) {
    return domMatch || dowMatch;
  }
  return domMatch && dowMatch;
}

function findNextAtOrAfter(sortedValues: readonly number[], target: number): number | undefined {
  for (const v of sortedValues) {
    if (v >= target) {
      return v;
    }
  }
  return undefined;
}

/**
 * Validates a standard 5-field Vixie Cron expression without requiring Node polyfills.
 */
export function validateCronExpr(cronExpr: string): CronValidationResult {
  try {
    parseCron(cronExpr);
    return { valid: true };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Computes the earliest UTC timestamp (ms) strictly greater than `afterUtcMs` matching
 * `cronExpr` in the specified IANA `timezone`, safely handling DST spring-forward gaps
 * and fall-back repeated wall-clock hours without duplicate fires or infinite loops.
 */
export function computeNextRunUtc(
  cronExpr: string,
  timezone: string,
  afterUtcMs: number,
): number {
  if (!Number.isFinite(afterUtcMs)) {
    throw new Error('afterUtcMs must be a finite number');
  }
  const parsed = parseCron(cronExpr);
  const fmt = getFormatter(timezone);

  const start = getZonedParts(afterUtcMs, fmt);
  let year = start.year;
  let month = start.month;
  let day = start.day;
  let hour = start.hour;
  let minute = start.minute;

  const firstMonth = parsed.months[0]!;
  const firstHour = parsed.hours[0]!;
  const firstMinute = parsed.minutes[0]!;
  const maxYear = start.year + MAX_SEARCH_YEARS;

  let iterations = 0;

  while (year <= maxYear && iterations < MAX_SEARCH_ITERATIONS) {
    iterations++;

    // 1. Align month
    if (!parsed.monthSet.has(month)) {
      const nextMonth = findNextAtOrAfter(parsed.months, month + 1);
      if (nextMonth === undefined) {
        year++;
        month = firstMonth;
      } else {
        month = nextMonth;
      }
      day = 1;
      hour = firstHour;
      minute = firstMinute;
      continue;
    }

    // 2. Align day within month
    const dim = daysInMonth(year, month);
    if (day > dim) {
      month++;
      if (month > 12) {
        month = 1;
        year++;
      }
      day = 1;
      hour = firstHour;
      minute = firstMinute;
      continue;
    }

    if (!matchesDay(parsed, year, month, day)) {
      day++;
      hour = firstHour;
      minute = firstMinute;
      continue;
    }

    // 3. Align hour
    if (!parsed.hourSet.has(hour)) {
      const nextHour = findNextAtOrAfter(parsed.hours, hour + 1);
      if (nextHour === undefined) {
        day++;
        hour = firstHour;
      } else {
        hour = nextHour;
      }
      minute = firstMinute;
      continue;
    }

    // 4. Align minute
    if (!parsed.minuteSet.has(minute)) {
      const nextMinute = findNextAtOrAfter(parsed.minutes, minute + 1);
      if (nextMinute === undefined) {
        hour++;
        if (hour > 23) {
          hour = firstHour;
          day++;
        }
        minute = firstMinute;
        continue;
      }
      minute = nextMinute;
    }

    // 5. Resolve wall-clock tuple to its first valid UTC occurrence
    const utcMs = resolveFirstWallClockUtcMs(fmt, year, month, day, hour, minute);
    if (utcMs !== null && utcMs > afterUtcMs) {
      return utcMs;
    }

    // Either a spring-forward gap (`utcMs === null`) or an already-passed / fall-back
    // repeated wall-clock minute (`utcMs <= afterUtcMs`): advance 1 wall-clock minute.
    minute++;
    if (minute >= 60) {
      minute = 0;
      hour++;
      if (hour >= 24) {
        hour = 0;
        day++;
        if (day > dim) {
          day = 1;
          month++;
          if (month > 12) {
            month = 1;
            year++;
          }
        }
      }
    }
  }

  throw new Error(
    `Cron expression "${cronExpr}" in timezone "${timezone}" has no matching run within ${MAX_SEARCH_YEARS} years`,
  );
}

/**
 * Computes the next `count` (default 5) execution timestamps as UTC ISO-8601 strings.
 */
export function previewNextRuns(
  cronExpr: string,
  timezone: string,
  count: number = 5,
  afterUtcMs: number = Date.now(),
): string[] {
  if (!Number.isInteger(count) || count < 0 || count > 100) {
    throw new Error('count must be an integer between 0 and 100');
  }
  const results: string[] = [];
  let cursor = afterUtcMs;
  for (let i = 0; i < count; i++) {
    const nextMs = computeNextRunUtc(cronExpr, timezone, cursor);
    results.push(new Date(nextMs).toISOString());
    cursor = nextMs;
  }
  return results;
}
