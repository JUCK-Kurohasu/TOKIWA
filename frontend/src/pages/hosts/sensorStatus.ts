/**
 * Pure helpers for the sensor status panel (GET /sensors/status, audit #218 / #196 / #200): which clock state to show,
 * how to word an offset, whether a log-source report is still fresh, how to word bytes that may be lower bounds.
 *
 * What the numbers can and cannot say (backend tokiwa.enrich.sensor_clock, tokiwa.sensors.log_source_stats):
 * - offset > 0: the sensor's clock is ahead by at least that much (reliable, can only under-state).
 * - offset < 0: the clock is behind OR delivery is late by at least that much. The server cannot tell which.
 * - state "unknown" is not "ok": it means no event arrived inside the window.
 * - the clock numbers are in memory per worker (reset by a restart); log-source numbers come from the database.
 */
import type { ClockState, LogSourceStats, SensorStatus } from "@/api/types";

export interface ClockVerdict {
  state: ClockState;
  alerting: boolean;
  /** Seconds; > 0 ahead, < 0 behind / late. null when unknown. */
  offsetSeconds: number | null;
}

export function clockVerdict(
  s: Pick<SensorStatus, "clock_state" | "clock_alerting" | "clock_offset_seconds">,
): ClockVerdict {
  const known = s.clock_state === "ok" || s.clock_state === "ahead" || s.clock_state === "behind";
  return {
    // A value the UI does not know yet is treated as unknown, never as ok.
    state: known ? s.clock_state : "unknown",
    alerting: s.clock_alerting === true,
    offsetSeconds: known ? s.clock_offset_seconds : null,
  };
}

/** "45 秒" / "5 分" / "2 時間 3 分" from a number of seconds (absolute value). Pass the UI language. */
export function skewText(seconds: number, lang: "ja" | "en"): string {
  const abs = Math.abs(seconds);
  const ja = lang === "ja";
  if (abs < 60) return ja ? `${Math.round(abs)} 秒` : `${Math.round(abs)} s`;
  const totalMin = Math.round(abs / 60);
  const d = Math.floor(totalMin / 1440);
  const h = Math.floor((totalMin % 1440) / 60);
  const m = totalMin % 60;
  if (ja) {
    if (d) return `${d} 日${h ? ` ${h} 時間` : ""}`;
    if (h) return `${h} 時間${m ? ` ${m} 分` : ""}`;
    return `${m} 分`;
  }
  if (d) return `${d} d${h ? ` ${h} h` : ""}`;
  if (h) return `${h} h${m ? ` ${m} min` : ""}`;
  return `${m} min`;
}

/** 1.5 KiB / 64.0 MiB / 2.3 GiB. */
export function bytesText(n: number | null | undefined): string {
  if (n == null) return "-";
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(v < 10 ? 2 : 1)} ${units[i]}`;
}

export interface Freshness {
  ageSeconds: number | null;
  stale: boolean;
}

/**
 * Is a log-source report recent? The agent reports every `agent.log_stats_seconds` (default 60); `window_seconds` in
 * the report is the span the line counts cover (about that interval). A report older than three intervals (at least
 * 3 minutes) is called stale. TODO(verify): the factor is a heuristic. `reported_at` is the *agent's* clock, so a sensor
 * whose clock is off looks fresher or staler than it is.
 */
export function logSourceFreshness(
  ls: Pick<LogSourceStats, "reported_at" | "window_seconds">,
  nowMs: number,
): Freshness {
  const t = Date.parse(ls.reported_at);
  if (Number.isNaN(t)) return { ageSeconds: null, stale: true };
  const age = Math.max(0, (nowMs - t) / 1000);
  const limit = Math.max(180, 3 * (ls.window_seconds > 0 ? ls.window_seconds : 60));
  return { ageSeconds: age, stale: age > limit };
}

export type StartupMissed =
  | { kind: "unknown" } // the agent could not tell
  | { kind: "none" }
  | { kind: "at_least"; bytes: number };

export function startupMissed(missed: number | null | undefined): StartupMissed {
  if (missed == null) return { kind: "unknown" };
  return missed > 0 ? { kind: "at_least", bytes: missed } : { kind: "none" };
}

/** A source that reports problems the operator should look at (errors, lost bytes). */
export function logSourceHasProblem(ls: LogSourceStats): boolean {
  return ls.errors > 0 || ls.dropped_bytes > 0 || (ls.startup?.missed_bytes ?? 0) > 0;
}
