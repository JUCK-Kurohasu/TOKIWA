/**
 * Server-side markers on stored events that change how an event should be read.
 *
 * - Degraded storage (#171): while the disk is nearly full, ingest stores events WITHOUT their large fields (raw
 *   record, request body, headers, LLM-app prompt) and adds the tag `storage_degraded` and the server-owned label
 *   `ingest.storage=degraded`. Detection and alerts ran on the complete event before it was stored.
 * - Scrubbed bodies (retention): older events can lose the same fields later (tag `body_scrubbed`).
 * - SYN_RECV summary (#216): the host sensor reports half-open connections as ONE summary event per local port per
 *   cycle (`labels.connection_summary = "syn_recv"`), not one event per connection. `source` is empty on purpose (the
 *   sources of half-open connections are unauthenticated). The labels come from a sensor, i.e. from a host that may
 *   itself be compromised, so every value is parsed defensively and the address sample is shown as text only.
 */
import type { TkEvent } from "@/api/types";

type NoteEvent = Pick<TkEvent, "tags" | "labels" | "kind" | "destination">;

export const DEGRADED_TAG = "storage_degraded";
export const DEGRADED_LABEL = "ingest.storage";
export const SCRUBBED_TAG = "body_scrubbed";
export const SUMMARY_LABEL = "connection_summary";
export const SUMMARY_KIND = "syn_recv";
const SAMPLE_MAX = 16;

export function isStorageDegraded(e: Pick<NoteEvent, "tags" | "labels">): boolean {
  return !!e.tags?.includes(DEGRADED_TAG) || e.labels?.[DEGRADED_LABEL] === "degraded";
}

export function isBodyScrubbed(e: Pick<NoteEvent, "tags">): boolean {
  return !!e.tags?.includes(SCRUBBED_TAG);
}

export interface SynSummary {
  /** Half-open connections that were new in this cycle (what the summary is about). null = label missing / invalid. */
  newCount: number | null;
  /** All half-open entries on that port at the time. */
  total: number | null;
  /** Distinct sources among the new ones. */
  sources: number | null;
  /** Up to 8 example source addresses written by the sensor (text; not validated here, shown as text only). */
  sample: string[];
  /** Local port the half-open connections were aimed at. */
  port: number | null;
  /** Local address. */
  localIp: string | null;
}

function intLabel(v: string | undefined): number | null {
  return v !== undefined && /^\d{1,12}$/.test(v.trim()) ? Number(v.trim()) : null;
}

/** null when the event is not a SYN_RECV summary. */
export function readSynSummary(e: NoteEvent): SynSummary | null {
  if (e.kind !== "connection" || e.labels?.[SUMMARY_LABEL] !== SUMMARY_KIND) return null;
  const l = e.labels ?? {};
  const sample = (l.syn_recv_sample ?? "")
    .split(",")
    .map((x) => x.trim())
    .filter((x) => x !== "")
    .slice(0, SAMPLE_MAX);
  return {
    newCount: intLabel(l.syn_recv_new),
    total: intLabel(l.syn_recv_total),
    sources: intLabel(l.syn_recv_sources),
    sample,
    port: e.destination?.port ?? null,
    localIp: e.destination?.ip ?? null,
  };
}

/** One line for list rows. */
export function synSummaryLine(s: SynSummary, lang: "ja" | "en"): string {
  const n = s.newCount === null ? "?" : String(s.newCount);
  const where = s.port !== null ? `:${s.port}` : "";
  return lang === "ja"
    ? `SYN_RECV サマリ（個別の接続ではありません）: 新規 ${n} 件 → ${where || "-"}`
    : `SYN_RECV summary (not individual connections): ${n} new -> ${where || "-"}`;
}
