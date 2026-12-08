import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { VersionPreview } from "@/api/types-lab-intel";
import { VersionPreviewView } from "./VersionPreview";

const base: VersionPreview = {
  input: "2.4.49-1",
  upstream: "2.4.49",
  revision: "-1",
  kind: "distro",
  normalized: true,
};

describe("version preview (#120)", () => {
  it("shows the upstream version and what was ignored", () => {
    const html = renderToStaticMarkup(<VersionPreviewView preview={base} />);
    expect(html).toContain("2.4.49");
    expect(html).toContain("-1");
    expect(html).toContain("バックポート");
  });

  it("says nothing when the server did not change the version", () => {
    const same: VersionPreview = {
      ...base,
      input: "1.0.0-rc1",
      upstream: "1.0.0-rc1",
      revision: null,
      kind: null,
      normalized: false,
    };
    expect(renderToStaticMarkup(<VersionPreviewView preview={same} />)).toBe("");
    expect(renderToStaticMarkup(<VersionPreviewView preview={null} />)).toBe("");
  });

  it("does not claim a backport for a Maven qualifier", () => {
    const maven: VersionPreview = {
      ...base,
      input: "5.3.17.RELEASE",
      upstream: "5.3.17",
      revision: ".RELEASE",
      kind: "maven",
    };
    const html = renderToStaticMarkup(<VersionPreviewView preview={maven} />);
    expect(html).toContain("5.3.17");
    expect(html).not.toContain("バックポート");
  });
});
