import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { KeyUnreadableNotice } from "./KeyUnreadableNotice";

describe("KeyUnreadableNotice (#228)", () => {
  it("renders nothing when every stored key is readable", () => {
    expect(renderToStaticMarkup(<KeyUnreadableNotice providers={undefined} />)).toBe("");
    expect(renderToStaticMarkup(<KeyUnreadableNotice providers={[]} />)).toBe("");
  });

  it("names the provider and says to enter the key again", () => {
    const html = renderToStaticMarkup(<KeyUnreadableNotice providers={["anthropic"]} />);
    expect(html).toContain('role="alert"');
    expect(html).toContain("保存済みの API キーを読み取れません");
    expect(html).toContain("anthropic");
    expect(html).toContain("mock には切り替わりません");
  });
});
