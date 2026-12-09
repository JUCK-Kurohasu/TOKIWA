import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ActionType } from "@/api/types";
import { CanaryAudienceNotice } from "./ResponseActions";

describe("CanaryAudienceNotice (audit #226)", () => {
  it("warns that every visitor of the path gets the decoy, for deploy_canary only", () => {
    const html = renderToStaticMarkup(<CanaryAudienceNotice action={{ action_type: "deploy_canary" }} />);
    expect(html).toContain("全利用者に影響します");
    expect(html).toContain("正規の利用者");
  });

  it("is silent for every other action type", () => {
    const others: ActionType[] = ["block_ip", "rate_limit", "tarpit", "deceive", "notify", "webhook"];
    for (const action_type of others) {
      expect(renderToStaticMarkup(<CanaryAudienceNotice action={{ action_type }} />)).toBe("");
    }
  });
});
