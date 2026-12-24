/**
 * When the UI may call an alert "AI". The server attributes an actor per incident; an alert only carries a score.
 */
import type { Alert } from "@/api/types";

/** Same as the server default of `detection.ai_agent_threshold`. */
export const AI_ALERT_THRESHOLD = 0.7;

/**
 * The value of a hidden development note was used (ADR-0010 S3). Someone who reads the page source does that too, so the
 * score counts only next to another AI signal (server: `correlate.scoring.UNCORROBORATED_AI_RULES`).
 */
export const DISCOVERY_RULE_ID = "deception.discovery";

type Scored = Pick<Alert, "ai_score" | "rule_id">;

/** The score of this alert says "AI agent" by itself (colour, marker). */
export function hasAiScore(a: Scored): boolean {
  return a.rule_id !== DISCOVERY_RULE_ID && (a.ai_score ?? 0) >= AI_ALERT_THRESHOLD;
}

/** The alert as a whole points to an AI agent (banner on the alert page). */
export function isAiAlert(a: Scored & Pick<Alert, "category">): boolean {
  return hasAiScore(a) || a.category === "ai_agent";
}
