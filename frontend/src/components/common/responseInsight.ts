/**
 * What an approver should know about a response proposal, read from `ResponseAction.result` (audit #129 / #186 / #187
 * / #202). Written by backend `tokiwa.respond.service` / `insight`.
 *
 * `result` is DB JSON: rows written before these features lack every key, and nothing guarantees the shape, so each
 * reader checks types and returns null instead of throwing. Nothing here is a verdict: the numbers are what the
 * server saw in its own telemetry when the proposal was made (a snapshot), and the XFF label is sender-controlled.
 */
import type {
  ActionExtension,
  ActionFlag,
  GateCoverage,
  ImpactEstimate,
  ResponseAction,
  TtlEscalation,
  XffSummary,
} from "@/api/types";

type Rec = Record<string, unknown>;

function isRec(v: unknown): v is Rec {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function num(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}
function strs(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

const FLAGS: readonly string[] = ["xff_derived", "high_impact", "non_gate_path"];

export function readFlags(result: Rec | null | undefined): ActionFlag[] {
  return strs(result?.flags).filter((f): f is ActionFlag => FLAGS.includes(f));
}

/** `ttl_escalation` as it matters to an approver: shown only when an earlier block exists (nth_block >= 2). */
export type TtlView =
  | {
      kind: "applied";
      nth: number;
      /** The TTL the proposal carries (already escalated). */
      ttlMinutes: number;
      baseMinutes: number;
      stepMinutes: number | null;
      lookbackDays: number;
    }
  | {
      kind: "auto_approved" | "explicit_ttl" | "not_longer";
      nth: number;
      baseMinutes: number;
      lookbackDays: number;
    };

export function readTtlEscalation(result: Rec | null | undefined): TtlView | null {
  const raw = result?.ttl_escalation;
  if (!isRec(raw)) return null;
  const prior = num(raw.prior_blocks);
  const nth = num(raw.nth_block);
  const base = num(raw.base_ttl_minutes);
  if (prior === null || prior < 1 || nth === null || base === null) return null; // the first block: nothing to say
  const lookbackDays = num(raw.lookback_days) ?? 0;
  const e = raw as Partial<TtlEscalation>;
  if (e.applied === true) {
    const ttl = num(raw.ttl_minutes);
    if (ttl === null) return null;
    return {
      kind: "applied",
      nth,
      ttlMinutes: ttl,
      baseMinutes: base,
      stepMinutes: num(raw.step_minutes),
      lookbackDays,
    };
  }
  if (e.skipped === "auto_approved" || e.skipped === "explicit_ttl" || e.skipped === "not_longer")
    return { kind: e.skipped, nth, baseMinutes: base, lookbackDays };
  return null;
}

export interface ImpactView {
  windowHours: number;
  otherSessions: number;
  otherUserAgents: number;
  /** null = no authentication event carried a user name and an outcome ("unknown", not zero). */
  loginUsers: number | null;
  limits: { sessions: number | null; userAgents: number | null; loginUsers: number | null };
  exceeded: { sessions: boolean; userAgents: boolean; loginUsers: boolean };
  /** The server's scan hit its row limit: the counts are lower bounds. */
  truncated: boolean;
}

export function readImpact(result: Rec | null | undefined): ImpactView | null {
  const raw = result?.impact_estimate;
  if (!isRec(raw)) return null;
  const sessions = num(raw.other_sessions);
  const uas = num(raw.other_user_agents);
  if (sessions === null || uas === null) return null;
  const e = raw as Partial<ImpactEstimate>;
  const limits = isRec(raw.limits) ? raw.limits : {};
  const exceeded = strs(raw.exceeded);
  return {
    windowHours: num(raw.window_hours) ?? 0,
    otherSessions: sessions,
    otherUserAgents: uas,
    loginUsers: num(raw.login_users),
    limits: {
      sessions: num(limits.sessions),
      userAgents: num(limits.user_agents),
      loginUsers: num(limits.login_users),
    },
    exceeded: {
      sessions: exceeded.includes("sessions"),
      userAgents: exceeded.includes("user_agents"),
      loginUsers: exceeded.includes("login_users"),
    },
    truncated: e.truncated === true,
  };
}

export function readXff(result: Rec | null | undefined): XffSummary | null {
  const raw = result?.xff;
  if (!isRec(raw)) return null;
  const events = num(raw.events);
  if (events === null || events < 1) return null;
  return { events, of_events: num(raw.of_events) ?? events, peer_ips: strs(raw.peer_ips) };
}

export function readGateCoverage(result: Rec | null | undefined): GateCoverage | null {
  const raw = result?.gate_coverage;
  if (!isRec(raw)) return null;
  const nonGate = strs(raw.non_gate_datasets);
  const datasets: Record<string, number> = {};
  if (isRec(raw.datasets))
    for (const [k, v] of Object.entries(raw.datasets)) {
      const n = num(v);
      if (n !== null) datasets[k] = n;
    }
  return {
    window_hours: num(raw.window_hours) ?? 0,
    datasets,
    non_gate_datasets: nonGate,
    covered_by_gate: nonGate.length === 0,
  };
}

export function readExtensions(result: Rec | null | undefined): ActionExtension[] {
  const raw = result?.extensions;
  if (!Array.isArray(raw)) return [];
  const out: ActionExtension[] = [];
  for (const x of raw) {
    if (!isRec(x)) continue;
    if (typeof x.at === "string" && typeof x.from === "string" && typeof x.to === "string")
      out.push({ at: x.at, ref: typeof x.ref === "string" ? x.ref : "", from: x.from, to: x.to });
  }
  return out;
}

export interface ActionInsight {
  ttl: TtlView | null;
  impact: ImpactView | null;
  xff: XffSummary | null;
  /** Datasets that do not pass through the Gate (empty: nothing to warn about, or not a Gate action). */
  nonGateDatasets: string[];
  gate: GateCoverage | null;
  extensions: ActionExtension[];
  flags: ActionFlag[];
  /** An impact limit is exceeded: policy does not auto-approve this proposal. */
  highImpact: boolean;
}

export function readActionInsight(a: Pick<ResponseAction, "result">): ActionInsight {
  const r = a.result ?? {};
  const flags = readFlags(r);
  const impact = readImpact(r);
  const gate = readGateCoverage(r);
  const x = impact?.exceeded;
  return {
    ttl: readTtlEscalation(r),
    impact,
    xff: readXff(r),
    nonGateDatasets: gate?.non_gate_datasets ?? [],
    gate,
    extensions: readExtensions(r),
    flags,
    // The server's flag, or the numbers themselves (a row written by a build that did not set the flag).
    highImpact: flags.includes("high_impact") || !!(x && (x.sessions || x.userAgents || x.loginUsers)),
  };
}

/** Worth a badge in the card header. */
export function hasCaution(i: ActionInsight): boolean {
  return i.highImpact || i.xff !== null || i.nonGateDatasets.length > 0;
}

export function hasInsight(i: ActionInsight): boolean {
  return hasCaution(i) || i.ttl !== null || i.impact !== null || i.extensions.length > 0;
}
