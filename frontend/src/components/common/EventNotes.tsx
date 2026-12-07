/**
 * Notices for events that must not be read at face value: stored without their body because the disk was nearly
 * full (#171), body removed by retention, and the SYN_RECV summary event (#216). See eventNotes.ts.
 */
import { Archive, DatabaseZap, Layers } from "lucide-react";
import type { TkEvent } from "@/api/types";
import { Badge } from "@/components/ui";
import { useLocal } from "@/lib/i18n";
import { isBodyScrubbed, isStorageDegraded, readSynSummary } from "./eventNotes";
import { Mono } from "./index";
import { Notice } from "./OpsKit";
import { fmt } from "./opsLabels";
import { SafeText } from "./SafeText";

const strings = {
  ja: {
    degradedTitle: "容量逼迫のため本文を保存していません",
    degradedBody:
      "このイベントは、保存先の空き容量が少ない間に届いたため、生レコード（raw）・リクエスト本文・ヘッダ・LLM アプリのプロンプトを保存せずに記録されています。検知とアラートは、保存前の完全なイベントで行われています。",
    scrubbedTitle: "保持期間を過ぎたため本文を消去しました",
    scrubbedBody:
      "生レコード・リクエスト本文・ヘッダなどは保存されていません（イベント自体は残っています）。",
    synTitle: "SYN_RECV（半開き）接続のサマリです。個別の接続ではありません",
    synBody:
      "ホストセンサーが 1 サイクルに新しく見つけた半開き接続を、ローカルポートごとに 1 件へまとめたイベントです。半開き接続の送信元は認証されておらず詐称され得るため、このイベントには送信元（source）がありません。",
    synNew: "新規",
    synTotal: "このポートの半開き合計",
    synSources: "送信元の種類",
    synSample: "送信元の例（最大 8 件・全部ではありません）",
    synUnknown: "不明",
    synCount: "{n} 件",
    synLocal: "宛先（ローカル）",
    badgeDegraded: "本文なし（容量逼迫）",
    badgeDegradedTitle: "容量逼迫のため本文を保存していません",
  },
  en: {
    degradedTitle: "Stored without its body because storage was nearly full",
    degradedBody:
      "This event arrived while free space was low, so it was recorded without its raw record, request body, headers and LLM-app prompt. Detection and alerts ran on the complete event before it was stored.",
    scrubbedTitle: "Body removed after the retention period",
    scrubbedBody: "The raw record, request body and headers are not stored (the event itself remains).",
    synTitle: "Summary of SYN_RECV (half-open) connections, not individual connections",
    synBody:
      "One event per local port that the host sensor built from the half-open connections it newly saw in a cycle. Sources of half-open connections are unauthenticated and can be spoofed, so this event has no source.",
    synNew: "New",
    synTotal: "Half-open on this port",
    synSources: "Distinct sources",
    synSample: "Example sources (up to 8; not all of them)",
    synUnknown: "unknown",
    synCount: "{n}",
    synLocal: "Destination (local)",
    badgeDegraded: "No body (storage low)",
    badgeDegradedTitle: "Stored without its body because storage was nearly full",
  },
};

export function EventNotes({ event }: { event: TkEvent }) {
  const L = useLocal(strings);
  const degraded = isStorageDegraded(event);
  const scrubbed = isBodyScrubbed(event);
  const syn = readSynSummary(event);
  if (!degraded && !scrubbed && !syn) return null;
  const count = (n: number | null) => (n === null ? L.synUnknown : fmt(L.synCount, { n }));
  return (
    <div className="space-y-2">
      {degraded && (
        <Notice
          tone="warn"
          icon={<DatabaseZap className="h-4 w-4 text-sev-medium" aria-hidden />}
          title={L.degradedTitle}
        >
          {L.degradedBody}
        </Notice>
      )}
      {scrubbed && !degraded && (
        <Notice
          tone="neutral"
          icon={<Archive className="h-4 w-4 text-muted" aria-hidden />}
          title={L.scrubbedTitle}
        >
          {L.scrubbedBody}
        </Notice>
      )}
      {syn && (
        <Notice
          tone="neutral"
          icon={<Layers className="h-4 w-4 text-muted" aria-hidden />}
          title={L.synTitle}
        >
          <p>{L.synBody}</p>
          <dl className="mt-1.5 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-0.5">
            <dt>{L.synLocal}</dt>
            <dd>
              <Mono>
                {syn.localIp ? <SafeText text={syn.localIp} /> : "-"}
                {syn.port !== null ? `:${syn.port}` : ""}
              </Mono>
            </dd>
            <dt>{L.synNew}</dt>
            <dd className="tabular-nums">{count(syn.newCount)}</dd>
            <dt>{L.synTotal}</dt>
            <dd className="tabular-nums">{count(syn.total)}</dd>
            <dt>{L.synSources}</dt>
            <dd className="tabular-nums">{count(syn.sources)}</dd>
            {syn.sample.length > 0 && (
              <>
                <dt>{L.synSample}</dt>
                <dd className="break-all">
                  {syn.sample.map((ip, i) => (
                    <span key={`${ip}-${i}`}>
                      {i > 0 && ", "}
                      <Mono>
                        <SafeText text={ip} />
                      </Mono>
                    </span>
                  ))}
                </dd>
              </>
            )}
          </dl>
        </Notice>
      )}
    </div>
  );
}

/** Compact badges for list rows. */
export function EventNoteBadges({ event }: { event: Pick<TkEvent, "tags" | "labels"> }) {
  const L = useLocal(strings);
  if (!isStorageDegraded(event)) return null;
  return (
    <Badge tone="warn" className="shrink-0" title={L.badgeDegradedTitle}>
      <DatabaseZap className="h-3 w-3" aria-hidden />
      {L.badgeDegraded}
    </Badge>
  );
}
