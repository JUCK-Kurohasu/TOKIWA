/** Read-access log (audit #167 / #235): GET /api/v1/audit/access (admin). Mirrors `schemas/access.py`. */
export interface AccessLogEntry {
  id: string;
  /** first read of the window */
  created_at: string;
  /** last read of the window */
  last_at: string;
  actor: string;
  actor_id: string | null;
  role: string | null;
  /** e.g. `events.list`, `alerts.get`, `copilot.tool.<name>` */
  route: string;
  target: string | null;
  filters: Record<string, unknown>;
  /** identical reads merged into this row */
  hits: number;
  /** items returned, summed over the hits */
  items: number;
}
