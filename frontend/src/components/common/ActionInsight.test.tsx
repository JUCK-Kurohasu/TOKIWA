import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ResponseAction } from "@/api/types";
import { ActionCautionBadges, ActionInsightDetails, ActionInsightPanel } from "./ActionInsight";
import { hasCaution, hasInsight, readActionInsight } from "./responseInsight";

function act(result: Record<string, unknown>, status = "active"): ResponseAction {
  return {
    id: "a1",
    action_type: "block_ip",
    target: "203.0.113.9",
    status,
    result,
  } as unknown as ResponseAction;
}

const IMPACT = {
  window_hours: 24,
  sessions: 14,
  other_sessions: 13,
  user_agents: 6,
  other_user_agents: 5,
  login_users: null,
  auth_events: 0,
  limits: { sessions: 10, user_agents: 4, login_users: 1 },
  exceeded: ["sessions", "user_agents"],
  truncated: false,
};

describe("response insight reader (#129 / #186 / #187 / #202)", () => {
  it("reads nothing from an older row or garbage, without throwing", () => {
    for (const result of [
      {},
      { ttl_escalation: "x", impact_estimate: 5, xff: [], gate_coverage: null, flags: "a" },
    ]) {
      const i = readActionInsight(act(result));
      expect(hasInsight(i)).toBe(false);
      expect(i.flags).toEqual([]);
    }
    expect(renderToStaticMarkup(<ActionInsightPanel action={act({})} />)).toBe("");
    expect(renderToStaticMarkup(<ActionCautionBadges action={act({})} />)).toBe("");
    expect(renderToStaticMarkup(<ActionInsightDetails action={act({})} />)).toBe("");
  });

  it("says nothing about the TTL for the first block (nth_block 1, prior_blocks 0)", () => {
    const i = readActionInsight(
      act({
        ttl_escalation: {
          nth_block: 1,
          prior_blocks: 0,
          base_ttl_minutes: 60,
          lookback_days: 30,
          applied: false,
        },
      }),
    );
    expect(i.ttl).toBeNull();
    expect(hasInsight(i)).toBe(false);
  });

  it("shows an escalated TTL before approval, and that auto-approval did not extend it", () => {
    const applied = act({
      ttl_escalation: {
        nth_block: 2,
        prior_blocks: 1,
        base_ttl_minutes: 60,
        lookback_days: 30,
        applied: true,
        step_minutes: 360,
        ttl_minutes: 360,
      },
    });
    const html = renderToStaticMarkup(<ActionInsightPanel action={applied} />);
    expect(html).toContain("2 回目の遮断のため、TTL を 6時間 に延長しています（基本 1時間）");
    expect(renderToStaticMarkup(<ActionCautionBadges action={applied} />)).toContain("TTL 延長（2 回目）");

    const auto = act({
      ttl_escalation: {
        nth_block: 3,
        prior_blocks: 2,
        base_ttl_minutes: 60,
        lookback_days: 30,
        applied: false,
        step_minutes: 1440,
        skipped: "auto_approved",
      },
    });
    const html2 = renderToStaticMarkup(<ActionInsightPanel action={auto} />);
    expect(html2).toContain("自動承認のため TTL は延長していません");
    // still waiting for a person (an auto-approval blocker applied): never claim it was auto-approved
    const waiting = renderToStaticMarkup(<ActionInsightPanel action={act(auto.result, "proposed")} />);
    expect(waiting).toContain("現在は承認待ち");
    expect(waiting).not.toContain("自動承認のため TTL は延長していません");
    // not an escalation, so no badge
    expect(renderToStaticMarkup(<ActionCautionBadges action={auto} />)).toBe("");
  });

  it("shows the impact estimate with unknown login users (null is not zero) and the limit that was exceeded", () => {
    const a = act({ impact_estimate: IMPACT, flags: ["high_impact"] });
    const i = readActionInsight(a);
    expect(i.highImpact).toBe(true);
    expect(i.impact?.loginUsers).toBeNull();
    const html = renderToStaticMarkup(<ActionInsightPanel action={a} />);
    expect(html).toContain("他のセッション");
    expect(html).toContain("13");
    expect(html).toContain("しきい値 10: 超過");
    expect(html).toContain("不明");
    expect(html).toContain("0 人という意味ではありません");
    expect(html).toContain("自動承認の対象になりません");
    expect(html).toContain("断定はできません");
    expect(renderToStaticMarkup(<ActionCautionBadges action={a} />)).toContain("影響が大きい可能性");
  });

  it("shows a known login count, and marks truncated counts as lower bounds", () => {
    const a = act({
      impact_estimate: { ...IMPACT, login_users: 3, exceeded: ["login_users"], truncated: true },
      flags: ["high_impact"],
    });
    const html = renderToStaticMarkup(<ActionInsightPanel action={a} />);
    expect(html).toContain("3+");
    expect(html).toContain("下限値");
    expect(html).not.toContain("0 人という意味ではありません");
  });

  it("does not claim high impact when nothing is over the limit", () => {
    const a = act({
      impact_estimate: { ...IMPACT, exceeded: [], other_sessions: 1, other_user_agents: 1 },
      flags: [],
    });
    const i = readActionInsight(a);
    expect(i.highImpact).toBe(false);
    expect(hasCaution(i)).toBe(false);
    const html = renderToStaticMarkup(<ActionInsightPanel action={a} />);
    expect(html).toContain("影響見積もり");
    expect(html).not.toContain("自動承認の対象になりません");
  });

  it("warns about X-Forwarded-For derived sources without asserting a spoof", () => {
    const a = act({
      xff_derived: true,
      xff: { events: 3, of_events: 5, peer_ips: ["198.51.100.7"] },
      flags: ["xff_derived"],
    });
    const html = renderToStaticMarkup(<ActionInsightPanel action={a} />);
    expect(html).toContain("X-Forwarded-For 由来の送信元");
    expect(html).toContain("詐称されている可能性があります");
    expect(html).toContain("198.51.100.7");
    expect(html).toContain("TCP 接続元として記録された値");
    expect(html).toContain("信用できません");
    expect(renderToStaticMarkup(<ActionCautionBadges action={a} />)).toContain("X-Forwarded-For 由来");
  });

  it("states that a path outside the Gate is not blocked", () => {
    const a = act({
      gate_coverage: {
        window_hours: 24,
        datasets: { "gate.http": 4, "nginx.access": 9 },
        non_gate_datasets: ["nginx.access"],
        covered_by_gate: false,
      },
      flags: ["non_gate_path"],
    });
    const html = renderToStaticMarkup(<ActionInsightPanel action={a} />);
    expect(html).toContain("この経路は Gate を通らないので遮断されません");
    expect(html).toContain("nginx.access");
    // covered: nothing to warn about
    const ok = act({
      gate_coverage: {
        window_hours: 24,
        datasets: { "gate.http": 4 },
        non_gate_datasets: [],
        covered_by_gate: true,
      },
    });
    expect(hasCaution(readActionInsight(ok))).toBe(false);
  });

  it("lists expiry extensions of an active action (collapsed in the card)", () => {
    const a = act({
      extensions: [
        {
          at: "2026-12-01T00:00:00+00:00",
          ref: "alert-123456789",
          from: "2026-12-01T01:00:00+00:00",
          to: "2026-12-01T02:00:00+00:00",
        },
        { bogus: true },
      ],
      extension_refs: ["alert-123456789"],
    });
    expect(readActionInsight(a).extensions).toHaveLength(1);
    const html = renderToStaticMarkup(<ActionInsightDetails action={a} />);
    expect(html).toContain("<details");
    expect(html).toContain("期限の延長履歴");
    expect(html).toContain("alert-12");
  });
});
