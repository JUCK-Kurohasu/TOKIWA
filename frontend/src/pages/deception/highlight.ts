/** Splits a preview body at the asset's values, so that they can be marked without rendering the body as HTML. */

export interface Part {
  text: string;
  mark: boolean;
}

/** Values shorter than this are ignored: marking every "a" of a page helps nobody. */
const MIN_LENGTH = 4;

export function splitByValues(body: string, values: readonly (string | null | undefined)[]): Part[] {
  const wanted = [...new Set(values)].filter((v): v is string => !!v && v.length >= MIN_LENGTH);
  if (!wanted.length || !body) return body ? [{ text: body, mark: false }] : [];
  // Longest first: one value may be the start of another one.
  wanted.sort((a, b) => b.length - a.length);
  const pattern = new RegExp(
    `(${wanted.map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})`,
    "g",
  );
  // split() with a capture group: even = text between, odd = a value
  return body
    .split(pattern)
    .map((text, i) => ({ text, mark: i % 2 === 1 }))
    .filter((p) => p.text !== "");
}
