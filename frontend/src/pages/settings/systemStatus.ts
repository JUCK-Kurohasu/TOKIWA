/**
 * Pure helpers for the readiness / retention cards (GET /health/ready, GET /retention/status).
 *
 * The readiness `checks` are NOT a fixed list: other modules add checks over time (the backend returns a plain dict),
 * so a check is shown generically: a status badge, an optional `detail`, and every other key as a key / value row whose
 * format is guessed from the key name (`*_bytes`, `*_percent`, `*_at` / `*_since`) and the value type.
 */
import type { ReadyCheck } from "@/api/types";

export type CheckTone = "accent" | "warn" | "neutral";

/** ok -> accent, degraded -> warn, anything else (unknown, a status added later) -> neutral, never "ok". */
export function checkTone(status: unknown): CheckTone {
  if (status === "ok") return "accent";
  if (status === "degraded") return "warn";
  return "neutral";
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
