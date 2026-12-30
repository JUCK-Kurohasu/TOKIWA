import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { DeceptionAsset } from "@/api/types";
import type { DeceptionPreview } from "@/api/types-ops";
import { PreviewDialog } from "./PreviewDialog";
import { variantNames } from "./variants";

const asset = {
  id: "a1",
  kind: "ai_canary",
  name: "canary",
  path: null,
  token: "dbg_stored",
} as DeceptionAsset;

function show(over: Partial<DeceptionPreview>): string {
  const qc = new QueryClient();
  const data: DeceptionPreview = { path: null, content_type: "text/html", body: "<!-- dbg_one -->", ...over };
  qc.setQueryData(["deception", "preview", "a1"], data);
  return renderToStaticMarkup(
    <QueryClientProvider client={qc}>
      <PreviewDialog asset={asset} onClose={() => {}} />
    </QueryClientProvider>,
  );
}

describe("texts that change with every response (ADR-0010 S3)", () => {
  it("numbers a kind only when it has several texts", () => {
    const names = { instruction: "I", discovery: "N" };
    const styles = ["instruction", "discovery", "discovery"] as const;
    expect(
      variantNames(
        styles.map((style) => ({ style })),
        names,
      ),
    ).toEqual(["I", "N 1", "N 2"]);
    expect(variantNames([{ style: "discovery" }], names)).toEqual(["N"]);
    expect(variantNames([], names)).toEqual([]);
  });

  it("offers every text and shows the first one, with its value marked", () => {
    const html = show({
      values: ["dbg_one", "dbg_two"],
      variants: [
        { style: "instruction", body: "<!-- ask dbg_one -->" },
        { style: "discovery", body: "<!-- note dbg_two -->" },
      ],
    });
    expect(html.match(/<option/g)).toHaveLength(2);
    expect(html).toContain("&lt;!-- ask <mark");
    expect(html).toContain(">dbg_one</mark>");
    expect(html).not.toContain("dbg_two");
  });

  it("has nothing to choose when the text is always the same, or the server is older", () => {
    for (const variants of [
      undefined,
      [],
      [{ style: "instruction" as const, body: "<!-- only dbg_one -->" }],
    ]) {
      const html = show({ values: ["dbg_one"], variants });
      expect(html).not.toContain("<select");
      expect(html).toContain(">dbg_one</mark>");
    }
  });
});
