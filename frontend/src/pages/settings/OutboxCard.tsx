/**
 * Notifications that did not reach a channel (GET /notify/outbox, admin; audit #199), and how approval requests are
 * retried and grouped (notify.outbox_* / notify.proposal_group_seconds; audit #199 / #188 ii).
 *
 * An approval request that no channel accepted is kept and retried in the background; the ones still waiting or given
 * up are listed here so a person notices a request that never arrived and opens it in /response. The rows carry no URL
 * secret (only scheme://host:port), but `last_error` and the title come from remote servers and notification text:
 * both are shown through SafeText.
 */
import { BellOff, ExternalLink } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import type { OutboxFilter, OutboxItem, OutboxStatus, Page, Severity } from "@/api/types";
import { Mono, SeverityBadge } from "@/components/common";
import { DataState } from "@/components/common/DataState";
import { escapeInvisible } from "@/components/common/invisible";
import { PagerBar } from "@/components/common/PagerBar";
import { SafeText } from "@/components/common/SafeText";
import { Time } from "@/components/common/Time";
import { Badge, Card, CardHeader, Select, Table, TBody, TD, TH, THead, TR } from "@/components/ui";
import { useApiQuery } from "@/hooks/useApi";
import { formatNumber } from "@/lib/format";
import { useLabel, useLocal } from "@/lib/i18n";

const FILTERS: OutboxFilter[] = ["unreached", "pending", "failed", "sent", "cancelled", "all"];
const TONES: Record<OutboxStatus, "warn" | "danger" | "accent" | "neutral"> = {
  pending: "warn",
  failed: "danger",
  sent: "accent",
  cancelled: "neutral",
};
const SEVERITY_VALUES = ["info", "low", "medium", "high", "critical"];

type Loc = { ja: string; en: string };

const FILTER_LABELS: Record<OutboxFilter, Loc> = {
  unreached: { ja: "未達（再送待ち + 諦めた）", en: "Unreached (retrying + given up)" },
  pending: { ja: "再送待ち", en: "Retrying" },
  failed: { ja: "諦めた", en: "Given up" },
  sent: { ja: "再送で送信済み", en: "Sent by a retry" },
  cancelled: { ja: "チャネル削除で中止", en: "Cancelled (channel deleted)" },
  all: { ja: "すべて", en: "All" },
};

const STATUS_LABELS: Record<OutboxStatus, Loc> = {
  pending: { ja: "再送待ち", en: "Retrying" },
  failed: { ja: "諦めた", en: "Given up" },
  sent: { ja: "再送で送信済み", en: "Sent by a retry" },
  cancelled: { ja: "中止", en: "Cancelled" },
};

/** [key, default, meaning] — defaults copied from backend config.NotifySettings (no API exposes the current values). */
const HOW: [string, string, Loc][] = [
  [
    "outbox_enabled",
    "true",
    {
      ja: "承認依頼が全チャネルに送れなかったとき、DB に残して再送します。false で従来どおり（警告ログのみ）。",
      en: "When no channel accepted an approval request it is kept in the database and retried. false: previous behaviour (warning log only).",
    },
  ],
  [
    "outbox_give_up_hours",
    "24",
    {
      ja: "この時間を過ぎたら再送を諦め、「諦めた」として記録します。",
      en: "After this many hours retrying stops and the record becomes 'given up'.",
    },
  ],
  [
    "outbox_initial_backoff_seconds",
    "30",
    {
      ja: "最初の再送までの待ち時間。以後は倍々に増え、±20% のばらつきが付きます。",
      en: "Wait before the first retry; it doubles after each try, with ±20% jitter.",
    },
  ],
  [
    "outbox_max_backoff_seconds",
    "3600",
    { ja: "再送の間隔の上限（秒）。", en: "Upper limit of the delay between retries (seconds)." },
  ],
  [
    "outbox_retention_days",
    "30",
    { ja: "送信済み・諦めた記録を消すまでの日数。", en: "Days before sent / given-up records are deleted." },
  ],
  [
    "proposal_group_seconds",
    "60",
    {
      ja: "同じキャンペーン（なければインシデント）の承認依頼は、最初の 1 件をすぐ送り、この秒数以内に続いた分を 1 通にまとめて送ります。提案は 1 件ずつ対処画面で承認できます。0 でまとめない。",
      en: "For approval requests of the same campaign (or incident when there is none), the first goes out at once and those within this many seconds follow as one message. Each proposal can still be approved one by one on the Response page. 0: no grouping.",
    },
  ],
];

const strings = {
  ja: {
    title: "未達の通知",
    desc: "承認依頼などが送れなかったチャネルごとの記録。再送待ちと、再送を諦めたものが対象です（管理者のみ）。",
    filter: "表示",
    count: "{n} 件",
    unreachedWarn:
      "{n} 件の通知が、まだ届いていません。承認依頼なら、対処画面で承認待ちの提案を直接確認してください。",
    none: "未達の通知はありません",
    noneHint: "送れなかった通知は、ここに表示されます。",
    channel: "チャネル",
    kind: "種別",
    notification: "通知",
    status: "状態",
    attempts: "試行",
    next: "次の試行",
    lastError: "最後のエラー",
    link: "対処を開く",
    giveUp: "再送の期限",
    gaveUp: "再送を諦めました。このチャネルには届いていません",
    kinds: "通知の種別",
    howTitle: "再送とまとめ送りの設定",
    howDefaults:
      "値は既定値です。現在値は設定ファイルまたは環境変数（TOKIWA_NOTIFY__<キー名>）で決まり、この画面では変更できません。",
    keyHead: "キー",
    defaultHead: "既定値",
    meaningHead: "意味",
  },
  en: {
    title: "Unreached notifications",
    desc: "Per-channel records of notifications (e.g. approval requests) that could not be sent: still being retried, or given up (admins only).",
    filter: "Show",
    count: "{n}",
    unreachedWarn:
      "{n} notification(s) have not arrived yet. For approval requests, check the proposals awaiting approval on the Response page directly.",
    none: "No unreached notifications",
    noneHint: "Notifications that could not be sent are listed here.",
    channel: "Channel",
    kind: "Kind",
    notification: "Notification",
    status: "Status",
    attempts: "Tries",
    next: "Next try",
    lastError: "Last error",
    link: "Open action",
    giveUp: "Retry until",
    gaveUp: "Given up. It did not reach this channel",
    kinds: "Notification kind",
    howTitle: "Retry and grouping settings",
    howDefaults:
      "Values are the defaults. The current values come from the config file or environment (TOKIWA_NOTIFY__<KEY>) and cannot be changed here.",
    keyHead: "Key",
    defaultHead: "Default",
    meaningHead: "Meaning",
  },
};

const LIMIT = 25;

export function outboxRowTone(item: Pick<OutboxItem, "status">): "warn" | "danger" | "accent" | "neutral" {
  return TONES[item.status] ?? "neutral";
}

export function OutboxCard() {
  const L = useLocal(strings);
  const label = useLabel();
  const [status, setStatus] = useState<OutboxFilter>("unreached");
  const [offset, setOffset] = useState(0);
  const q = useApiQuery<Page<OutboxItem>>(
    ["notify", "outbox", status, offset],
    "/notify/outbox",
    { status, limit: LIMIT, offset },
    { refetchInterval: 30_000, keepPrevious: true },
  );
  const page = q.data;
  const total = page?.total ?? 0;
  return (
    <Card>
      <CardHeader
        title={
          <span className="flex items-center gap-2">
            {L.title}
            {page && total > 0 && status === "unreached" && (
              <Badge tone="danger">{L.count.replace("{n}", formatNumber(total))}</Badge>
            )}
          </span>
        }
        description={L.desc}
        actions={
          <Select
            aria-label={L.filter}
            value={status}
            onChange={(e) => {
              setStatus(e.target.value as OutboxFilter);
              setOffset(0);
            }}
          >
            {FILTERS.map((f) => (
              <option key={f} value={f}>
                {label(FILTER_LABELS[f])}
              </option>
            ))}
          </Select>
        }
      />
      <DataState
        loading={q.isLoading}
        error={q.error}
        empty={!!page && page.items.length === 0}
        emptyTitle={L.none}
        emptyHint={L.noneHint}
        emptyIcon={<BellOff className="h-6 w-6 opacity-60" />}
        onRetry={() => q.refetch()}
        className="p-4"
      >
        {page && (
          <>
            {status === "unreached" && total > 0 && (
              <p className="border-b border-line bg-sev-medium/10 px-4 py-2 text-xs">
                {L.unreachedWarn.replace("{n}", formatNumber(total))}
              </p>
            )}
            <Table>
              <THead>
                <tr>
                  <TH>{L.channel}</TH>
                  <TH>{L.notification}</TH>
                  <TH>{L.status}</TH>
                  <TH>{L.attempts}</TH>
                  <TH className="hidden lg:table-cell">{L.next}</TH>
                  <TH>{L.lastError}</TH>
                  <TH className="w-24" />
                </tr>
              </THead>
              <TBody>
                {page.items.map((it) => (
                  <TR key={it.id}>
                    <TD className="max-w-[200px]">
                      <div className="truncate text-sm font-medium" title={escapeInvisible(it.channel_name)}>
                        <SafeText text={it.channel_name} />
                      </div>
                      <div className="flex items-center gap-1.5 text-[11px] text-muted">
                        <Badge className="font-mono">{it.channel_kind}</Badge>
                        <Mono className="truncate">
                          <SafeText text={it.destination} />
                        </Mono>
                      </div>
                    </TD>
                    <TD className="max-w-[260px]">
                      <div className="flex items-center gap-1.5">
                        {SEVERITY_VALUES.includes(it.severity) && (
                          <SeverityBadge severity={it.severity as Severity} />
                        )}
                        <span className="font-mono text-[11px] text-muted" title={L.kinds}>
                          <SafeText text={it.notification_kind} />
                        </span>
                      </div>
                      <div className="mt-0.5 line-clamp-2 break-words text-xs">
                        <SafeText text={it.title} />
                      </div>
                      <div className="text-[11px] text-muted">
                        <Time iso={it.created_at} />
                      </div>
                    </TD>
                    <TD>
                      <Badge tone={outboxRowTone(it)}>
                        {STATUS_LABELS[it.status] ? label(STATUS_LABELS[it.status]) : it.status}
                      </Badge>
                      {it.status === "pending" && it.expires_at && (
                        <div className="mt-0.5 text-[11px] text-muted">
                          {L.giveUp}: <Time iso={it.expires_at} />
                        </div>
                      )}
                      {it.status === "failed" && (
                        <div className="mt-0.5 text-[11px] text-sev-critical">{L.gaveUp}</div>
                      )}
                    </TD>
                    <TD className="tabular-nums">{it.attempts}</TD>
                    <TD className="hidden whitespace-nowrap text-xs lg:table-cell">
                      {it.status === "pending" ? (
                        <Time iso={it.next_attempt_at} />
                      ) : (
                        <span className="text-muted">-</span>
                      )}
                    </TD>
                    <TD className="max-w-[260px] text-xs">
                      {it.last_error ? (
                        <span
                          className="line-clamp-3 break-words text-muted"
                          title={escapeInvisible(it.last_error, true)}
                        >
                          <SafeText text={it.last_error} />
                        </span>
                      ) : (
                        <span className="text-muted">-</span>
                      )}
                    </TD>
                    <TD className="text-right">
                      {it.action_id && (
                        <Link
                          to={`/response?action=${encodeURIComponent(it.action_id)}`}
                          className="inline-flex items-center gap-1 text-xs text-accent hover:underline"
                        >
                          {L.link}
                          <ExternalLink className="h-3 w-3" aria-hidden />
                        </Link>
                      )}
                    </TD>
                  </TR>
                ))}
              </TBody>
            </Table>
            <PagerBar
              total={total}
              limit={LIMIT}
              offset={offset}
              onOffset={setOffset}
              className="border-t border-line px-4 py-2"
            />
          </>
        )}
      </DataState>
      <details className="border-t border-line px-4 py-3 text-xs">
        <summary className="cursor-pointer font-medium text-muted hover:text-fg">{L.howTitle}</summary>
        <p className="mt-2 text-muted">{L.howDefaults}</p>
        <Table className="mt-2">
          <THead>
            <tr>
              <TH>{L.keyHead}</TH>
              <TH>{L.defaultHead}</TH>
              <TH>{L.meaningHead}</TH>
            </tr>
          </THead>
          <TBody>
            {HOW.map(([key, def, text]) => (
              <TR key={key}>
                <TD className="whitespace-nowrap">
                  <Mono>notify.{key}</Mono>
                </TD>
                <TD>
                  <Mono>{def}</Mono>
                </TD>
                <TD className="text-muted">{label(text)}</TD>
              </TR>
            ))}
          </TBody>
        </Table>
      </details>
    </Card>
  );
}
