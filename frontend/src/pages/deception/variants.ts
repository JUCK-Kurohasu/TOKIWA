/** Names for the hidden texts a response may carry, as options of the preview's select. */
import type { DeceptionPreviewVariant } from "@/api/types-ops";

type Style = DeceptionPreviewVariant["style"];

/** One name per text, in order: the kind, numbered where there is more than one text of it. */
export function variantNames(
  variants: readonly Pick<DeceptionPreviewVariant, "style">[],
  names: Record<Style, string>,
): string[] {
  const total: Partial<Record<Style, number>> = {};
  for (const v of variants) total[v.style] = (total[v.style] ?? 0) + 1;
  const seen: Partial<Record<Style, number>> = {};
  return variants.map((v) => {
    const n = (seen[v.style] ?? 0) + 1;
    seen[v.style] = n;
    return (total[v.style] ?? 0) > 1 ? `${names[v.style]} ${n}` : names[v.style];
  });
}
