/** Display helpers for the read-access log tab (kept free of React so they can be tested directly). */
import type { AccessLogEntry } from "@/api/types-p10";

/** `key=value` pairs of the filter the reader used, in a stable order; empty when there was none. */
export function filterSummary(filters: Record<string, unknown> | null | undefined): string {
  return Object.entries(filters ?? {})
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`)
    .join(" ");
}

/** Length of the window the row covers (first to last read), in whole seconds; never negative. */
export function windowSeconds(e: Pick<AccessLogEntry, "created_at" | "last_at">): number {
  const a = Date.parse(e.created_at);
  const b = Date.parse(e.last_at);
  if (Number.isNaN(a) || Number.isNaN(b)) return 0;
  return Math.max(0, Math.round((b - a) / 1000));
}

/** "0s", "45s", "4m 10s": compact span for the window column. */
export function formatSpan(seconds: number): string {
  if (seconds < 60) return `${seconds}s`;
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return s ? `${m}m ${s}s` : `${m}m`;
}

/** ISO lower bound for `since`, computed once when the filter is applied (a moving bound would refetch forever). */
export function sinceFromHours(hours: number, now: number = Date.now()): string {
  return hours > 0 ? new Date(now - hours * 3600_000).toISOString() : "";
}

/** Query parameters for the API: only what the endpoint accepts (actor, route, target, since), blanks dropped. */
export function accessParams(
  f: { actor: string; route: string; target: string; since: string },
  limit: number,
  offset: number,
) {
  return {
    actor: f.actor.trim() || undefined,
    route: f.route.trim() || undefined,
    target: f.target.trim() || undefined,
    since: f.since || undefined,
    limit,
    offset,
  };
}
