import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { AsnGroups } from "@/api/types-asn";
import { AsnGroupsView } from "./AsnGroupsCard";

const base: AsnGroups = {
  available: true,
  reason: null,
  attribution: "",
  groups: [],
  unknown: [],
  truncated: false,
};

describe("ASN groups card (#250)", () => {
  it("shows addresses of two /24s under one ASN, the unknown ones apart and the credit line", () => {
    const html = renderToStaticMarkup(
      <AsnGroupsView
        data={{
          ...base,
          attribution: "ASN data: Example Data Co.",
          groups: [{ asn: 64500, asn_org: "Example Transit", ips: ["198.51.100.77", "203.0.113.7"] }],
          unknown: ["8.8.8.8"],
        }}
      />,
    );
    expect(html).toContain("AS64500");
    expect(html).toContain("Example Transit");
    expect(html).toContain("198.51.100.77");
    expect(html).toContain("203.0.113.7");
    expect(html).toContain("8.8.8.8");
    expect(html).toContain("ASN data: Example Data Co.");
    expect(html).toContain("2 アドレス");
    // exactly one group
    expect(html.match(/AS\d+/g)).toHaveLength(1);
  });

  it("omits the credit line when none is set", () => {
    const html = renderToStaticMarkup(
      <AsnGroupsView data={{ ...base, groups: [{ asn: 64501, asn_org: null, ips: ["192.0.2.9"] }] }} />,
    );
    expect(html).toContain("AS64501");
    expect(html).not.toContain("border-t");
  });

  it("says so when no ASN data is configured, warns on a failed load and hides otherwise", () => {
    expect(
      renderToStaticMarkup(<AsnGroupsView data={{ ...base, available: false, reason: "not_configured" }} />),
    ).toContain("未設定");
    expect(
      renderToStaticMarkup(<AsnGroupsView data={{ ...base, available: false, reason: "load_failed" }} />),
    ).toContain("読み込めませんでした");
    expect(
      renderToStaticMarkup(<AsnGroupsView data={{ ...base, available: false, reason: "loading" }} />),
    ).toBe("");
    expect(renderToStaticMarkup(<AsnGroupsView data={base} />)).toBe("");
  });
});
