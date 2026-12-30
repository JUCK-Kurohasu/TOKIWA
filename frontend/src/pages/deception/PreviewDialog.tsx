/**
 * Preview of what a Mirage asset actually serves (GET /deception/preview/{id}).
 * The body is shown as text — never rendered as HTML — with the asset's values highlighted. The hidden text of upstream
 * pages differs from response to response, so every text it is picked from can be looked at.
 */
import { useQuery } from "@tanstack/react-query";
import { Bot, Eye } from "lucide-react";
import { Fragment, useId, useMemo, useState } from "react";
import { api } from "@/api/client";
import type { DeceptionAsset } from "@/api/types";
import type { DeceptionPreview } from "@/api/types-ops";
import { Notice } from "@/components/common/OpsKit";
import { fmt } from "@/components/common/opsLabels";
import { Button, Dialog, ErrorState, Select, Skeleton } from "@/components/ui";
import { useLocal } from "@/lib/i18n";
import { type Part, splitByValues } from "./highlight";
import { KindTag } from "./kinds";
import { variantNames } from "./variants";

const strings = {
  ja: {
    title: "プレビュー: {name}",
    path: "パス",
    type: "Content-Type",
    size: "{n} 文字",
    textOnly:
      "本文はテキストとして表示しています（HTML はレンダリングしません）。紫の強調は、この資産の値（カナリア値・ハニートークン）です。",
    aiNote:
      "隠しテキストはブラウザの画面には出ません（HTML コメント・不可視要素など）。届くのは、HTML をそのまま読む LLM エージェントや、ページのソースを開いた人です。",
    text: "文面",
    instruction: "指示型",
    discovery: "発見型",
    perResponse:
      "応答ごとに、この {n} 件から 1 件を選んで挿し込み、値も毎回作り直します。ここに出ている値は見本ですが、使えば本物と同じく検知します。",
    tokenHits: "資産の値の出現: {n} 箇所",
    empty: "本文は空です",
    close: "閉じる",
  },
  en: {
    title: "Preview: {name}",
    path: "Path",
    type: "Content-Type",
    size: "{n} chars",
    textOnly:
      "The body is shown as text (HTML is not rendered). Purple marks the values of this asset (canary value, honeytoken).",
    aiNote:
      "The hidden text never appears on the page (HTML comment, invisible element …). It reaches an LLM agent that reads the raw HTML, and a person who opens the page source.",
    text: "Text",
    instruction: "Instruction",
    discovery: "Development note",
    perResponse:
      "Each response gets one of these {n} texts, with a newly made value. The value shown here is an example, but using it trips like any other.",
    tokenHits: "Occurrences of the asset's values: {n}",
    empty: "The body is empty",
    close: "Close",
  },
};

function Highlighted({ parts }: { parts: Part[] }) {
  return (
    <>
      {parts.map((part, i) =>
        part.mark ? (
          <mark key={i} className="rounded-sm bg-ai/30 px-0.5 text-ai">
            {part.text}
          </mark>
        ) : (
          <Fragment key={i}>{part.text}</Fragment>
        ),
      )}
    </>
  );
}

export function PreviewDialog({ asset, onClose }: { asset: DeceptionAsset | null; onClose: () => void }) {
  const L = useLocal(strings);
  const q = useQuery({
    queryKey: ["deception", "preview", asset?.id],
    queryFn: () => api.get<DeceptionPreview>(`/deception/preview/${encodeURIComponent(asset?.id ?? "")}`),
    enabled: !!asset,
    staleTime: 0,
  });
  const data = q.data;
  const selectId = useId();
  const [picked, setPicked] = useState({ asset: "", index: 0 });
  const variants = data?.variants ?? [];
  const index = picked.asset === asset?.id ? picked.index : 0;
  const body = variants[index]?.body ?? data?.body ?? "";
  const parts = useMemo(
    () => splitByValues(body, data?.values ?? [asset?.token]),
    [body, data?.values, asset?.token],
  );
  const hits = parts.filter((p) => p.mark).length;

  return (
    <Dialog
      open={!!asset}
      onClose={onClose}
      wide
      title={
        <span className="flex items-center gap-2">
          <Eye className="h-4 w-4 text-accent" aria-hidden />
          {fmt(L.title, { name: asset?.name ?? "" })}
        </span>
      }
      footer={<Button onClick={onClose}>{L.close}</Button>}
    >
      {asset && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
            <KindTag kind={asset.kind} />
            {data && (
              <>
                <span>
                  <span className="text-muted">{L.path}: </span>
                  <span className="font-mono">{data.path ?? "-"}</span>
                </span>
                <span>
                  <span className="text-muted">{L.type}: </span>
                  <span className="font-mono">{data.content_type}</span>
                </span>
                <span className="text-muted">{fmt(L.size, { n: body.length })}</span>
                {asset.token && <span className="text-ai">{fmt(L.tokenHits, { n: hits })}</span>}
              </>
            )}
          </div>
          {asset.kind === "ai_canary" && (
            <Notice tone="ai" icon={<Bot className="h-4 w-4 text-ai" aria-hidden />}>
              {L.aiNote}
            </Notice>
          )}
          {variants.length > 1 && (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
              <label htmlFor={selectId} className="text-muted">
                {L.text}
              </label>
              <Select
                id={selectId}
                value={String(index)}
                onChange={(e) => setPicked({ asset: asset.id, index: Number(e.target.value) })}
              >
                {variantNames(variants, L).map((name, i) => (
                  <option key={name} value={i}>
                    {name}
                  </option>
                ))}
              </Select>
              <span className="min-w-60 flex-1 text-muted">{fmt(L.perResponse, { n: variants.length })}</span>
            </div>
          )}
          {q.isLoading ? (
            <Skeleton className="h-64" />
          ) : q.error ? (
            <ErrorState error={q.error} />
          ) : data ? (
            body ? (
              <pre className="max-h-[55vh] overflow-auto whitespace-pre-wrap break-all rounded-md border border-line bg-bg p-3 font-mono text-xs leading-relaxed">
                <Highlighted parts={parts} />
              </pre>
            ) : (
              <p className="text-sm text-muted">{L.empty}</p>
            )
          ) : null}
          <p className="text-[11px] text-muted">{L.textOnly}</p>
        </div>
      )}
    </Dialog>
  );
}
