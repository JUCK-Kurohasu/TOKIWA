import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { DeceptionDiagnostics } from "@/api/types-p9-decoy";
import { hasSeedDiagnostics, SeedDiagnosticsNotice } from "./SeedDiagnosticsNotice";

const base: DeceptionDiagnostics = {
  upstream_check: { enabled: true, window_days: 7, max_events: 5000, gate_events_in_window: true },
  seed_skipped: [],
  seed_unverified: [],
};

const skip = {
  name: "env decoy",
  kind: "decoy_path",
  path: "/.env",
  reason: "upstream_route" as const,
  upstream_events: 5000,
  at_least: true,
  last_seen: "2026-12-08T10:00:00+00:00",
  last_status: 200,
};

describe("SeedDiagnosticsNotice", () => {
  it("renders nothing while loading, when the request failed, and when both lists are empty", () => {
    expect(renderToStaticMarkup(<SeedDiagnosticsNotice diagnostics={undefined} />)).toBe("");
    expect(renderToStaticMarkup(<SeedDiagnosticsNotice diagnostics={null} />)).toBe("");
    expect(renderToStaticMarkup(<SeedDiagnosticsNotice diagnostics={base} />)).toBe("");
    expect(hasSeedDiagnostics(base)).toBe(false);
  });

  it("lists the defaults that were not created because the upstream answered", () => {
    const d: DeceptionDiagnostics = { ...base, seed_skipped: [skip] };
    expect(hasSeedDiagnostics(d)).toBe(true);
    const html = renderToStaticMarkup(<SeedDiagnosticsNotice diagnostics={d} />);
    expect(html).toContain("既定のデコイ 1 件を作成しませんでした");
    expect(html).toContain("/.env");
    expect(html).toContain("env decoy");
    expect(html).toContain("5,000");
    expect(html).toContain("以上");
    expect(html).toContain("ステータス 200");
    // nothing about the other list
    expect(html).not.toContain("確認できないまま");
  });

  it("lists the paths that could not be verified, separately", () => {
    const html = renderToStaticMarkup(
      <SeedDiagnosticsNotice diagnostics={{ ...base, seed_unverified: ["/.env", "/llms.txt"] }} />,
    );
    expect(html).toContain("既定のデコイ 2 件は、上流の応答を確認できないまま作成しました");
    expect(html).toContain("/llms.txt");
    expect(html).not.toContain("作成しませんでした");
  });

  it("shows both when both have entries", () => {
    const html = renderToStaticMarkup(
      <SeedDiagnosticsNotice
        diagnostics={{
          ...base,
          seed_skipped: [{ ...skip, path: "/admin", upstream_events: 3, at_least: false, last_status: 302 }],
          seed_unverified: ["/x"],
        }}
      />,
    );
    expect(html).toContain("作成しませんでした");
    expect(html).toContain("確認できないまま");
    expect(html).not.toContain("以上");
  });
});
