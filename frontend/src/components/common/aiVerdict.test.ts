import { describe, expect, it } from "vitest";
import { hasAiScore, isAiAlert } from "./aiVerdict";

const alert = (over: object) => ({
  rule_id: "ai.agent_session",
  category: "ai_agent" as const,
  ai_score: 0.9,
  ...over,
});

describe("AI verdict of an alert (ADR-0010 S3)", () => {
  it("never calls the use of a development note an AI agent, whatever its score", () => {
    const a = alert({ rule_id: "deception.discovery", category: "deception", ai_score: 0.85 });
    expect(hasAiScore(a)).toBe(false);
    expect(isAiAlert(a)).toBe(false);
  });

  it("keeps the verdict for every other alert", () => {
    expect(isAiAlert(alert({}))).toBe(true);
    expect(isAiAlert(alert({ ai_score: null }))).toBe(true); // by category
    expect(hasAiScore(alert({ ai_score: null }))).toBe(false);
    expect(isAiAlert(alert({ rule_id: "web.sqli", category: "exploit_attempt", ai_score: 0.69 }))).toBe(
      false,
    );
    expect(isAiAlert(alert({ rule_id: "deception.trip", category: "deception", ai_score: 0.99 }))).toBe(true);
  });
});
