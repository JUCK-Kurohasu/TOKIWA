/**
 * Pure helpers for the readiness / retention cards (GET /health/ready, GET /retention/status).
 *
 * The readiness `checks` are NOT a fixed list: other modules add checks over time (the backend returns a plain dict),
 * so a check is shown generically: a status badge, an optional `detail`, and every other key as a key / value row whose
 * format is guessed from the key name (`*_bytes`, `*_percent`, `*_at` / `*_since`) and the value type.
 */
import type { ReadyCheck, ReadyResponse } from "@/api/types";
import type { HealthResponse } from "@/api/types-p9-decoy";

export type CheckTone = "accent" | "warn" | "danger" | "neutral";

/**
 * ok -> accent, warning -> warn (needs attention, still working), degraded -> danger (something is not working),
 * anything else (unknown, a status added later) -> neutral, never "ok".
 */
export function checkTone(status: unknown): CheckTone {
  if (status === "ok") return "accent";
  if (status === "warning") return "warn";
  if (status === "degraded") return "danger";
  return "neutral";
}

/** Checks that only GET /health reports (GET /health/ready does not call system_checks()). Shown with the readiness ones. */
const HEALTH_ONLY_CHECKS = ["deception_policy"] as const;

/**
 * The readiness checks plus the /health-only ones the card shows (#233: `deception_policy`). A name that /health/ready
 * also returns wins, so a check is never listed twice. `health` may be undefined (not loaded / not allowed): then
 * nothing is added.
 */
export function mergeHealthChecks(
  ready: ReadyResponse["checks"] | undefined,
  health: HealthResponse | undefined,
): [string, ReadyCheck][] {
  const out: [string, ReadyCheck][] = Object.entries(ready ?? {});
  for (const name of HEALTH_ONLY_CHECKS) {
    const c = health?.checks?.[name];
    if (c && typeof c === "object" && !out.some(([n]) => n === name)) out.push([name, c as ReadyCheck]);
  }
  return out;
}

/** Worst status over the shown checks, starting from the status /health/ready reported for itself. */
export function overallStatus(base: unknown, checks: [string, ReadyCheck][]): "ok" | "warning" | "degraded" {
  if (base === "degraded" || checks.some(([, c]) => c.status === "degraded")) return "degraded";
  return checks.some(([, c]) => c.status === "warning") ? "warning" : "ok";
}

export type ValueKind = "null" | "bool" | "number" | "bytes" | "percent" | "time" | "text" | "json";

export interface CheckEntry {
  key: string;
  kind: ValueKind;
  value: unknown;
}

const HIDDEN = new Set(["status", "detail"]);

function isIso(v: string): boolean {
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(v) && !Number.isNaN(Date.parse(v));
}

export function entryKind(key: string, value: unknown): ValueKind {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return "bool";
  if (typeof value === "number") {
    if (key.endsWith("_bytes")) return "bytes";
    if (key.endsWith("_percent")) return "percent";
    return "number";
  }
  if (typeof value === "string") return isIso(value) && /(_at|_since)$/.test(key) ? "time" : "text";
  return "json";
}

/** The rows of one check, without `status` / `detail` (shown separately). */
export function checkEntries(check: ReadyCheck): CheckEntry[] {
  return Object.entries(check)
    .filter(([k]) => !HIDDEN.has(k))
    .map(([key, value]) => ({ key, kind: entryKind(key, value), value }));
}

export function checkDetail(check: ReadyCheck): string | null {
  return typeof check.detail === "string" && check.detail ? check.detail : null;
}

/** Days setting: 0 = keep for ever (backend RetentionSettings). */
export function isDaysKey(key: string): boolean {
  return key.endsWith("_days");
}

/** Keys of the retention settings the card shows first (the rest follow, in the order the server sent them). */
export function orderSettings(settings: Record<string, unknown>): [string, unknown][] {
  const entries = Object.entries(settings);
  const days = entries.filter(([k]) => isDaysKey(k) && !k.startsWith("pressure_"));
  const pressure = entries.filter(([k]) => k.startsWith("pressure_"));
  const rest = entries.filter(([k]) => !isDaysKey(k) && !k.startsWith("pressure_"));
  return [...days, ...pressure, ...rest];
}
