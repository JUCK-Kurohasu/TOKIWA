/**
 * Preview under a software version field: "matching will use the upstream version 2.4.49 (revision -1 ignored)".
 * The normalization rules are the server's (GET /intel/version-preview); this file only fetches and displays.
 */
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { api } from "@/api/client";
import type { VersionPreview } from "@/api/types-lab-intel";
import { useLocal } from "@/lib/i18n";

const strings = {
  ja: {
    use: "照合に使う版",
    ignored: "無視",
    backport:
      "ディストリのパッケージ版は、上流と同じ版番号でも修正がバックポートされている場合があります。照合結果の注記を確認してください。",
    maven: "Maven の修飾子（.RELEASE など）は同じリリースとして扱います。",
    build: "ビルドメタデータは版の比較に使いません。",
  },
  en: {
    use: "Matched as",
    ignored: "ignored",
    backport:
      "A distribution's package version can carry backported fixes under the same upstream number. Check the note on the match.",
    maven: "Maven qualifiers (.RELEASE etc.) are treated as the same release.",
    build: "Build metadata is not used when comparing versions.",
  },
};

/** Pure view: renders nothing unless the server changed the input. */
export function VersionPreviewView({ preview }: { preview: VersionPreview | null | undefined }) {
  const L = useLocal(strings);
  if (!preview?.normalized) return null;
  const why = preview.kind === "maven" ? L.maven : preview.kind === "build" ? L.build : L.backport;
  return (
    <p className="mt-0.5 text-[11px] leading-tight text-muted" title={why} data-testid="version-preview">
      {L.use}: <span className="font-mono text-ai">{preview.upstream}</span>
      {preview.revision && (
        <>
          {" "}
          ({preview.revision} {L.ignored})
        </>
      )}
    </p>
  );
}

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const id = setTimeout(() => setV(value), ms);
    return () => clearTimeout(id);
  }, [value, ms]);
  return v;
}

/** Fetches the preview for a non-empty version (debounced; the answer for a given input never changes). */
export function RowVersionPreview({ version, ecosystem }: { version: string; ecosystem: string }) {
  const v = useDebounced(version.trim(), 400);
  const eco = ecosystem.trim();
  const { data } = useQuery({
    queryKey: ["intel", "version-preview", v, eco],
    queryFn: () => api.get<VersionPreview>("/intel/version-preview", { version: v, ecosystem: eco }),
    enabled: v.length > 0,
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  });
  // The cached answer belongs to the debounced input: hide it while the field holds something else.
  if (!data || data.input !== version.trim()) return null;
  return <VersionPreviewView preview={data} />;
}
