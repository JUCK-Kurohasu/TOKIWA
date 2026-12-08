import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { GateScopeNotice } from "./TokensTab";

describe("GateScopeNotice", () => {
  it("warns that the gate scope reads the deception layout and the honeytoken values", () => {
    const html = renderToStaticMarkup(<GateScopeNotice scopes={["ingest", "gate"]} />);
    expect(html).toContain('role="note"');
    expect(html).toContain("gate_derive_key");
  });

  it("stays out of the way for other scopes", () => {
    expect(renderToStaticMarkup(<GateScopeNotice scopes={["ingest"]} />)).toBe("");
    expect(renderToStaticMarkup(<GateScopeNotice scopes={[]} />)).toBe("");
  });
});
