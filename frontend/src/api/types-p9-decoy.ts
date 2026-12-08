/** Deception upstream-route check (audit #226): POST/PATCH `force`, GET /deception/diagnostics. */

/** POST /deception/assets and PATCH /deception/assets/{id} accept this extra field (never returned). */
export interface DeceptionForce {
  /** true = create / move / enable even though the upstream answers the path (409 otherwise; audited). */
  force?: boolean;
}

export interface DeceptionSeedSkip {
  name: string;
  kind: string;
  path: string;
  reason: "upstream_route";
  upstream_events: number;
  /** The scan limit was reached: the real count can be higher. */
  at_least: boolean;
  last_seen: string;
  last_status: number;
}

export interface DeceptionUpstreamCheckStatus {
  enabled: boolean;
  window_days: number;
  max_events: number;
  /** false = the Gate reported no gate.http event in the window: decoys are created unverified. */
  gate_events_in_window: boolean;
}

export interface DeceptionDiagnostics {
  upstream_check: DeceptionUpstreamCheckStatus;
  seed_skipped: DeceptionSeedSkip[];
  seed_unverified: string[];
}
