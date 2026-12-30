import { describe, expect, it } from "vitest";
import { splitByValues } from "./highlight";

describe("splitByValues", () => {
  it("marks every value of the asset, whichever text it is in", () => {
    const body = "a=dbg_one x dbg_two+dbg_one";
    const parts = splitByValues(body, ["dbg_one", "dbg_two"]);
    expect(parts.filter((p) => p.mark).map((p) => p.text)).toEqual(["dbg_one", "dbg_two", "dbg_one"]);
    expect(parts.map((p) => p.text).join("")).toBe(body);
  });

  it("prefers the longer value and takes values literally", () => {
    expect(splitByValues("k=abcd12 abcd", ["abcd", "abcd12"]).filter((p) => p.mark)).toEqual([
      { text: "abcd12", mark: true },
      { text: "abcd", mark: true },
    ]);
    expect(splitByValues("axxxb a.*b", ["a.*b"]).filter((p) => p.mark)).toEqual([
      { text: "a.*b", mark: true },
    ]);
  });

  it("returns the body as it is when there is nothing to mark", () => {
    for (const values of [[], [null], [undefined, ""], ["abc"]]) {
      expect(splitByValues("abc body", values)).toEqual([{ text: "abc body", mark: false }]);
    }
    expect(splitByValues("", ["dbg_one"])).toEqual([]);
  });
});
