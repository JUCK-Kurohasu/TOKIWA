/**
 * TypeScript mirrors of backend Pydantic schemas (backend/src/tokiwa/schemas/*.py).
 * Keep field names identical. When a backend schema changes, update this file in the same PR.
 * Resource-specific response wrappers (dashboard stats etc.) live next to the page that uses them.
 */

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export type ActorType = "human" | "automated_scanner" | "ai_agent" | "benign" | "unknown";

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

// ---------- events ----------
export type EventKind =
  | "http"
  | "port_snapshot"
  | "port_change"
  | "connection"
  | "ids_alert"
  | "dns"
  | "process"
  | "auth"
  | "deception"
  | "llm_app"
  | "custom";

export interface Endpoint {
  ip?: string | null;
  port?: number | null;
  hostname?: string | null;
  geo_country?: string | null;
  asn?: number | null;
  asn_org?: string | null;
  /** Server-assigned on `source`: IPv4 /24 or IPv6 /64 (campaign prefix length), e.g. "2001:db8:1:2::/64" (#201). */
  ip_prefix?: string | null;
}

export interface HttpInfo {
  method?: string | null;
  scheme?: string | null;
  host?: string | null;
  path?: string | null;
  query?: string | null;
  headers?: Record<string, string>;
  header_order?: string[];
  user_agent?: string | null;
  referrer?: string | null;
  content_type?: string | null;
  request_body_size?: number | null;
  request_body?: string | null;
  status?: number | null;
  response_size?: number | null;
  response_content_type?: string | null;
  duration_ms?: number | null;
  http_version?: string | null;
}

export interface ProcessInfo {
  pid?: number | null;
  name?: string | null;
  exe?: string | null;
  cmdline?: string | null;
  username?: string | null;
}

export interface ListeningSocket {
  protocol: string;
  bind_ip: string;
  port: number;
  process?: ProcessInfo | null;
}

export interface TkEvent {
  id: string;
  timestamp: string;
  ingested_at?: string | null;
  kind: EventKind;
  dataset: string;
  sensor_id?: string | null;
  message?: string | null;
  host?: { name?: string | null; ip?: string[]; os?: string | null } | null;
  source?: Endpoint | null;
  destination?: Endpoint | null;
  http?: HttpInfo | null;
  network?: Record<string, unknown> | null;
  port?: { listeners?: ListeningSocket[]; change?: string | null; socket?: ListeningSocket | null } | null;
  ids?: Record<string, unknown> | null;
  deception?: Record<string, unknown> | null;
  llm_app?: Record<string, unknown> | null;
  process?: ProcessInfo | null;
  session_id?: string | null;
  /** ADR-0008 C: actor grouped across addresses inside its prefix (server-assigned). */
  campaign_id?: string | null;
  asset_id?: string | null;
  tags?: string[];
  labels?: Record<string, string>;
  raw?: Record<string, unknown> | null;
}

// ---------- triage ----------
export type AttackStage =
  | "reconnaissance"
  | "resource_development"
  | "initial_access"
  | "execution"
  | "persistence"
  | "privilege_escalation"
  | "defense_evasion"
  | "credential_access"
  | "discovery"
  | "lateral_movement"
  | "collection"
  | "command_and_control"
  | "exfiltration"
  | "impact"
  | "none";

export type ActionType =
  | "block_ip"
  | "rate_limit"
  | "tarpit"
  | "deceive"
  | "deploy_canary"
  | "notify"
  | "webhook"
  | "nftables_block";

export interface RecommendedAction {
  action_type: ActionType;
  target: string;
  reason: string;
  ttl_minutes?: number | null;
}

export interface TriageResult {
  severity: Severity;
  category: string;
  confidence: number;
  actor_type: ActorType;
  ai_agent_likelihood: number;
  ai_agent_indicators: string[];
  attack_stage: AttackStage;
  mitre_techniques: string[];
  summary: string;
  rationale: string;
  evidence_ids: string[];
  next_steps: string[];
  recommended_actions: RecommendedAction[];
}

export interface TriageRecord {
  result: TriageResult;
  tier: string;
  model?: string | null;
  /** Provider that actually answered; "mock" = no LLM was called. Null for rules / older records. */
  provider?: string | null;
  prompt_version: string;
  llm_call_id?: string | null;
  escalated: boolean;
  rejected_evidence_ids: string[];
}

// ---------- alerts / incidents / sessions ----------
export type AlertStatus = "new" | "triaging" | "triaged" | "acknowledged" | "resolved" | "false_positive";
export type AlertCategory =
  | "recon"
  | "scan"
  | "exploit_attempt"
  | "credential_attack"
  | "ai_agent"
  | "prompt_injection"
  | "deception"
  | "port_deviation"
  | "policy"
  | "vuln_exposure"
  | "ids"
  | "anomaly"
  | "other";

export interface Alert {
  id: string;
  created_at: string;
  updated_at: string;
  first_seen: string;
  last_seen: string;
  count: number;
  fingerprint: string;
  rule_id: string;
  detector: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: number;
  category: AlertCategory;
  mitre: string[];
  ai_score: number | null;
  source_ip: string | null;
  entities: Record<string, string>;
  evidence_event_ids: string[];
  tags: string[];
  details: Record<string, unknown>;
  status: AlertStatus;
  incident_id: string | null;
  triage: TriageRecord | null;
}

export interface AlertDetail extends Alert {
  evidence: TkEvent[];
}

export type IncidentStatus = "open" | "investigating" | "contained" | "resolved" | "false_positive";

export interface Incident {
  id: string;
  created_at: string;
  updated_at: string;
  first_seen: string;
  last_seen: string;
  title: string;
  summary: string;
  severity: Severity;
  status: IncidentStatus;
  category: AlertCategory;
  actor_type: ActorType;
  ai_score: number | null;
  source_ips: string[];
  alert_count: number;
  kill_chain: string[];
  mitre: string[];
  triage: TriageRecord | null;
  assignee: string | null;
  tags: string[];
}

export interface IncidentDetail extends Incident {
  alerts: Alert[];
  actions: ResponseAction[];
}

export interface ActorSession {
  id: string;
  source_ip: string;
  client_fingerprint: string;
  user_agent: string | null;
  first_seen: string;
  last_seen: string;
  request_count: number;
  error_count: number;
  unique_paths: number;
  features: Record<string, unknown>;
  ai_score: number;
  classification: ActorType;
  incident_id: string | null;
}

// ---------- response / deception / notify ----------
export type ActionStatus =
  | "proposed"
  | "approved"
  | "active"
  | "expired"
  | "reverted"
  | "rejected"
  | "failed";

export interface ResponseAction {
  id: string;
  created_at: string;
  updated_at: string;
  action_type: ActionType;
  target: string;
  params: Record<string, unknown>;
  reason: string;
  proposed_by: "rule" | "llm" | "user" | "policy";
  incident_id: string | null;
  alert_id: string | null;
  status: ActionStatus;
  reversible: boolean;
  ttl_minutes: number | null;
  approved_by: string | null;
  approved_at: string | null;
  executed_at: string | null;
  expires_at: string | null;
  reverted_at: string | null;
  result: Record<string, unknown>;
  /** Audit #130: username behind an API proposal (null for rule / llm / policy). */
  proposed_by_user?: string | null;
  /** Audit #130: proposals that arrived after approval (the reason stays what the approver saw). */
  notes?: ActionNote[];
}

export interface ActionNote {
  at: string;
  proposed_by: "rule" | "llm" | "user" | "policy";
  by: string;
  reason: string;
  incident_id: string | null;
  alert_id: string | null;
}

export type DeceptionKind = "honeytoken" | "decoy_path" | "ai_canary" | "labyrinth";

export interface DeceptionAsset {
  id: string;
  kind: DeceptionKind;
  name: string;
  path: string | null;
  token: string | null;
  content_template: string | null;
  description: string | null;
  enabled: boolean;
  created_at: string;
  trip_count: number;
  last_tripped: string | null;
}

export type ChannelKind = "webhook" | "slack" | "discord" | "email";

export interface NotificationChannel {
  id: string;
  kind: ChannelKind;
  name: string;
  config: Record<string, unknown>;
  min_severity: Severity;
  enabled: boolean;
  created_at: string;
}

// ---------- intel ----------
export interface SoftwareItem {
  vendor?: string | null;
  product: string;
  version?: string | null;
  cpe?: string | null;
  ecosystem?: string | null;
}

export type AssetKind = "host" | "service" | "web_app" | "llm_app" | "network_device" | "other";

export interface Asset {
  id: string;
  name: string;
  kind: AssetKind;
  hostname: string | null;
  ips: string[];
  software: SoftwareItem[];
  criticality: Severity;
  owner: string | null;
  tags: string[];
  notes: string | null;
  /**
   * Audit #217: refuse response actions whose target overlaps this asset's `ips` (propose / execute / Gate policy);
   * active blocks are reverted within ~30 s. Default false.
   */
  protected_from_block: boolean;
  created_at: string;
  updated_at: string;
}

export interface VulnRecord {
  id: string;
  aliases: string[];
  sources: string[];
  title: string | null;
  description: string | null;
  published: string | null;
  modified: string | null;
  cvss_score: number | null;
  cvss_vector: string | null;
  severity: Severity | null;
  epss: number | null;
  epss_percentile: number | null;
  kev: boolean;
  kev_date_added: string | null;
  kev_due_date: string | null;
  kev_ransomware: boolean | null;
  cwe: string[];
  affected: SoftwareItem[];
  references: string[];
  /** Per-source raw data; `withdrawn_at` / `withdrawn` mark advisories withdrawn by their feed (audit #132). */
  data?: Record<string, unknown>;
}

export interface VulnMatch {
  id: string;
  vuln_id: string;
  asset_id: string;
  software: SoftwareItem | null;
  reason: string;
  confidence: number;
  status: "open" | "mitigated" | "accepted" | "false_positive";
  created_at: string;
}

export type Priority = "P1" | "P2" | "P3" | "P4";

export interface ProposedRule {
  kind: string;
  title: string;
  content: string;
  rationale: string;
}

export interface AdvisoryAnalysis {
  title: string;
  priority: Priority;
  summary: string;
  exploitation_status: string;
  affected_assets: string[];
  impact: string;
  mitigations: string[];
  detection_opportunities: string[];
  proposed_rules: ProposedRule[];
  references: string[];
  confidence: number;
}

export interface Advisory {
  id: string;
  created_at: string;
  vuln_ids: string[];
  title: string;
  priority: Priority;
  status: string;
  analysis: AdvisoryAnalysis;
  llm_call_id: string | null;
}

export interface IntelItem {
  id: string;
  source: string;
  url: string | null;
  title: string;
  summary: string | null;
  published: string | null;
  fetched_at: string;
  vuln_ids: string[];
  tags: string[];
  relevance: number | null;
}

export interface ResearchFinding {
  title: string;
  summary: string;
  cve_ids: string[];
  affected_products: string[];
  exploitation: string;
  relevance_to_assets: string;
  recommended_actions: string[];
  source_urls: string[];
}

export interface ResearchReport {
  id: string;
  created_at: string;
  topic: string;
  output: { findings: ResearchFinding[]; overall_assessment: string };
  citations: Record<string, unknown>[];
  llm_call_id: string | null;
}

// ---------- system ----------
export interface LLMCall {
  id: string;
  created_at: string;
  provider: string;
  model: string;
  tier: string;
  purpose: string;
  prompt_version: string;
  status: "ok" | "refused" | "error" | "budget_exceeded" | "invalid_output";
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  web_search_requests: number;
  cost_usd: number;
  latency_ms: number;
  related: Record<string, string>;
  error: string | null;
  /** "table" | "snapshot" | "unpriced" (model not in the pricing table: estimated at the highest known rates) | null */
  cost_basis?: string | null;
}

export interface LLMCallDetail extends LLMCall {
  request_redacted: string | null;
  response_text: string | null;
}

export interface Rule {
  id: string;
  kind: "sigma";
  title: string;
  content: string;
  status: "active" | "disabled" | "proposed" | "rejected";
  source: "builtin" | "user" | "llm";
  created_at: string;
  updated_at: string;
  hit_count: number;
  meta: Record<string, unknown>;
}

export interface DetectorInfo {
  id: string;
  name: string;
  description: string;
  category: string;
  kinds: string[];
  enabled: boolean;
  mitre: string[];
}

export interface JobInfo {
  name: string;
  interval_seconds: number;
  running: boolean;
  last_started: string | null;
  last_finished: string | null;
  last_error: string | null;
  run_count: number;
}

export interface ApiToken {
  id: string;
  name: string;
  scopes: string[];
  prefix: string;
  created_at: string;
  last_used: string | null;
  revoked: boolean;
  /** Ingest binding (null = unrestricted): events are forced to one of these sensor ids. */
  allowed_sensor_ids?: string[] | null;
  /** Ingest binding (null = unrestricted): fnmatch patterns of datasets this token may send. */
  allowed_datasets?: string[] | null;
  /** null = never expires. An expired token is refused with 401. */
  expires_at?: string | null;
  created_by?: string | null;
  /** id of the token this one replaced (POST /tokens/{id}/rotate). */
  rotated_from?: string | null;
  /** Client networks the token may be used from (null = any address). Audit #40. */
  allowed_cidrs?: string[] | null;
  /** Client address of the last accepted request. */
  last_used_ip?: string | null;
}

// ---------- gate status (schemas/gate_status.py, GET /gate/status) ----------
export interface GateInstance {
  token_name: string;
  source_ip: string;
  first_seen: string;
  last_seen: string;
  last_version: string;
  last_status: number;
  fetch_count: number;
  /** last_version equals the current policy version */
  current: boolean;
  /** no poll for longer than stale_after_seconds */
  stale: boolean;
}

export interface GateActionReflection {
  action_id: string;
  active_since: string;
  /** Gates whose last poll happened after the action became active */
  gates_applied: number;
  /** ... of which still polling */
  gates_applied_fresh: number;
  last_applied_at: string | null;
}

export interface GateStatus {
  generated_at: string;
  current_version: string;
  stale_after_seconds: number;
  gates: GateInstance[];
  actions: GateActionReflection[];
}

// ---------- response action insight (ResponseAction.result keys written by respond/service.py, insight.py) ----------
// `ResponseAction.result` stays a loose record (old rows lack every key below, and it is DB JSON). These types
// describe what the server writes today; read them through `readActionInsight()` (components/common/responseInsight.ts).

/** result.flags */
export type ActionFlag = "xff_derived" | "high_impact" | "non_gate_path";

/** result.ttl_escalation (audit #129 b). Present for every network proposal with a TTL, also for the first block. */
export interface TtlEscalation {
  nth_block: number;
  prior_blocks: number;
  base_ttl_minutes: number;
  lookback_days: number;
  /** The TTL stored with the proposal is the escalated one. */
  applied: boolean;
  step_minutes?: number | null;
  /** Only when applied. */
  ttl_minutes?: number;
  /** Why it was not applied. */
  skipped?: "auto_approved" | "explicit_ttl" | "not_longer";
}

/** result.impact_estimate (audit #187 B). `login_users` is null when no sensor reports auth outcomes. */
export interface ImpactEstimate {
  window_hours: number;
  sessions: number;
  other_sessions: number;
  user_agents: number;
  other_user_agents: number;
  login_users: number | null;
  auth_events: number;
  limits: { sessions: number; user_agents: number; login_users: number };
  /** Limits that are exceeded: "sessions" | "user_agents" | "login_users". */
  exceeded: string[];
  /** The scan hit its row limit: the counts are lower bounds. */
  truncated: boolean;
}

/** result.xff (audit #186 B): evidence whose source address was taken from X-Forwarded-For. */
export interface XffSummary {
  events: number;
  of_events: number;
  peer_ips: string[];
}

/** result.gate_coverage (audit #202): datasets the target was seen on in the window. */
export interface GateCoverage {
  window_hours: number;
  datasets: Record<string, number>;
  non_gate_datasets: string[];
  covered_by_gate: boolean;
}

/** result.extensions[] (audit #129 a, opt-in `response.extend_on_evidence`). */
export interface ActionExtension {
  at: string;
  ref: string;
  from: string;
  to: string;
}

// ---------- notification outbox (schemas/notify_outbox.py, GET /notify/outbox; admin) ----------
export type OutboxStatus = "pending" | "sent" | "failed" | "cancelled";
export type OutboxFilter = "unreached" | "pending" | "failed" | "sent" | "cancelled" | "all";

export interface OutboxItem {
  id: string;
  created_at: string;
  updated_at: string;
  status: OutboxStatus;
  channel_id: string;
  channel_kind: string;
  channel_name: string;
  /** `scheme://host:port` only (no path, header or password). */
  destination: string;
  notification_kind: string;
  severity: string;
  title: string;
  action_id: string | null;
  attempts: number;
  next_attempt_at: string | null;
  last_attempt_at: string | null;
  /** Retrying stops here (created_at + notify.outbox_give_up_hours). */
  expires_at: string | null;
  sent_at: string | null;
  last_error: string | null;
}

// ---------- sensors (schemas/sensors.py, schemas/log_sources.py, GET /sensors/status) ----------
export type ClockState = "ok" | "ahead" | "behind" | "unknown";

export interface DatasetClockStatus {
  dataset: string;
  /** > 0: the clock is ahead by at least that much (certain). < 0: the clock is behind OR delivery is late. */
  offset_seconds: number;
  state: "ok" | "ahead" | "behind";
  /** First beyond the threshold (server clock); null when ok. */
  since: string | null;
  alerting: boolean;
  events: number;
  clamped_events: number;
  last_clamped_at: string | null;
  last_clamped_lead_seconds: number | null;
}

/** What the agent found unread when it (re)started. */
export interface LogSourceStartup {
  reported_at: string;
  /** new | same | rotated | truncated | missing */
  state: string;
  unread_bytes: number;
  skipped_bytes: number;
  /** null = could not be told; otherwise a lower bound of bytes that were lost. */
  missed_bytes: number | null;
  rotated_path: string | null;
  rotated_unread_bytes: number | null;
}

export interface LogSourceStats {
  sensor_id: string | null;
  host: string | null;
  /** "<parser>:<path>" */
  source: string;
  parser: string;
  /** When the agent created its newest stats event. */
  reported_at: string;
  window_seconds: number;
  lines: number;
  lines_window: number;
  errors: number;
  unparsed: number;
  bad_time: number;
  /** Lost to copytruncate before they were read (a lower bound). */
  dropped_bytes: number;
  lag_bytes: number;
  size_bytes: number;
  rotations: number;
  truncations: number;
  startup: LogSourceStartup | null;
}

export interface SensorStatus {
  sensor_id: string;
  last_seen: string;
  /** "unknown" = no event inside the clock window (not "ok"). */
  clock_state: ClockState;
  clock_offset_seconds: number | null;
  clock_alerting: boolean;
  datasets: DatasetClockStatus[];
  log_sources: LogSourceStats[];
}

export interface SensorStatusResponse {
  generated_at: string;
  /** The clock state is in memory, per worker: it covers events received since this time. */
  observing_since: string;
  threshold_seconds: number;
  window_seconds: number;
  alert_after_seconds: number;
  log_sources_window_seconds: number;
  sensors: SensorStatus[];
}

// ---------- readiness / retention (api/routes/readiness.py; the backend has no response_model: plain dicts) ----------
/** One entry of /health/ready `checks`. Names are not fixed (other modules add checks): render them generically. */
export type ReadyCheck = { status?: string; detail?: string } & Record<string, unknown>;

export interface ReadyResponse {
  status: "ok" | "degraded";
  checks: Record<string, ReadyCheck>;
}

/** GET /retention/status: `capacity` (retention/capacity.py CapacityState.as_dict). */
export interface RetentionCapacity {
  /** "disk" | "db_size" | "disk+db_size" | "unknown" */
  source: string;
  free_percent: number | null;
  disk_total_bytes: number | null;
  disk_free_bytes: number | null;
  db_bytes: number | null;
  reusable_bytes: number;
  /** Purge uses the shorter `pressure_*` retention. */
  pressure: boolean;
  /** New events are stored without their large fields. */
  degraded: boolean;
  measured_at: string | null;
}

/** retention/purge.py StepResult.as_dict */
export interface RetentionStep {
  name: string;
  table: string;
  /** "delete" | "scrub" */
  action: string;
  days: number;
  cutoff: string | null;
  rows: number;
  protected: number;
  truncated: boolean;
}

/** retention/purge.py PurgeReport.as_dict */
export interface RetentionReport {
  dry_run: boolean;
  pressure: boolean;
  started_at: string;
  finished_at: string | null;
  policy: Record<string, unknown>;
  steps: RetentionStep[];
  protected: Record<string, number>;
  reclaim: string | null;
  capacity: Record<string, unknown>;
}

export interface RetentionStatus {
  enabled: boolean;
  capacity: RetentionCapacity;
  last_run: RetentionReport | null;
  /** config.RetentionSettings as JSON (days: 0 = keep for ever). */
  settings: Record<string, unknown>;
  /** Only with `?plan=true`: what the next run would remove (dry run). */
  plan?: RetentionReport;
}

/** `Notification.reliable` / `DeliveryResult.queued` exist in the backend (notify/) but are not part of any API response. */
