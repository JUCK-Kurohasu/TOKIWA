/** Copilot link policy (issue #237). GET/PUT/DELETE /api/v1/copilot/link-policy. */
export interface CopilotLinkPolicy {
  /** Effective list: the admin override when `source` is "runtime", else `default_domains`. */
  allowed_domains: string[];
  /** `copilot.link_allowed_domains` (what "reset" goes back to). */
  default_domains: string[];
  source: "config" | "runtime";
  /** `copilot.block_tool_result_urls` (read-only here). */
  block_tool_result_urls: boolean;
  updated_at?: string | null;
  updated_by?: string | null;
}
