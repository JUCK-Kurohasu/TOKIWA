import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { Asset } from "@/api/types";
import { AssetDialog } from "./AssetDialog";

function asset(over: Partial<Asset> = {}): Asset {
  return {
    id: "as1",
    name: "web-1",
    kind: "host",
    hostname: null,
    ips: ["10.0.0.5"],
    software: [],
    criticality: "medium",
    owner: null,
    tags: [],
    notes: null,
    protected_from_block: false,
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    ...over,
  };
}

function render(a: Asset | null, readOnly = false): string {
  return renderToStaticMarkup(
    <QueryClientProvider client={new QueryClient()}>
      <AssetDialog open asset={a} readOnly={readOnly} onClose={() => {}} />
    </QueryClientProvider>,
  );
}

describe("asset protection from blocking (#217)", () => {
  it("is off by default and explains what it does", () => {
    const html = render(asset());
    expect(html).toContain("遮断から保護");
    expect(html).toContain("すでに有効な遮断は取り消されます");
    expect(html).toContain("保護しない");
    expect(html).toContain('aria-checked="false"');
  });

  it("shows the protected state", () => {
    const html = render(asset({ protected_from_block: true }));
    expect(html).toContain("保護中");
    expect(html).toContain('aria-checked="true"');
  });

  it("offers no switch to a viewer or while creating", () => {
    expect(render(asset(), true)).not.toContain('role="switch"');
    const created = render(null);
    expect(created).not.toContain('role="switch"');
    expect(created).toContain("作成したあとに設定できます");
  });
});
