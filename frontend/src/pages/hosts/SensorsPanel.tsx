/**
 * Sensors (hosts page, "sensors" tab): clock offset per sensor (#218) and per-log-source lag / loss (#196 / #200).
 * Data: GET /sensors/status. Sensor ids, datasets, hosts and log paths are chosen by the sender or come from its
 * files, so they are shown through SafeText.
 *
 * The clock numbers live in the server's memory per worker and reset on restart; the log-source numbers come from the
 * database. See sensorStatus.ts for what each number can and cannot say.
 */
import { Clock, FileText, TriangleAlert } from "lucide-react";
import type { DatasetClockStatus, LogSourceStats, SensorStatus, SensorStatusResponse } from "@/api/types";
import { Mono } from "@/components/common";
import { DataState } from "@/components/common/DataState";
import { Notice } from "@/components/common/OpsKit";
import { fmt, useNow } from "@/components/common/opsLabels";
import { SafeText } from "@/components/common/SafeText";
import { Time } from "@/components/common/Time";
import { Badge, Card, CardHeader, Table, TBody, TD, TH, THead, TR } from "@/components/ui";
import { useApiQuery } from "@/hooks/useApi";
import { formatDateTime, formatNumber, timeAgo } from "@/lib/format";
import { type Lang, useLabel, useLang, useLocal } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import {
  bytesText,
  clockVerdict,
  logSourceFreshness,
  logSourceHasProblem,
  skewText,
  startupMissed,
} from "./sensorStatus";

const STARTUP_STATES: Record<string, { ja: string; en: string }> = {
  new: { ja: "初回", en: "first run" },
  same: { ja: "継続", en: "continued" },
  rotated: { ja: "ローテーション", en: "rotated" },
  truncated: { ja: "切り詰め", en: "truncated" },
  missing: { ja: "ファイルなし", en: "file missing" },
};

const strings = {
  ja: {
    title: "センサーの状態",
    desc: "センサーごとの時計のずれと、エージェントが tail しているログソースの遅れ・欠落。",
    scope:
      "時計の状態は、このサーバー（ワーカー）が {since} 以降に受け取ったイベントから測っています。再起動で空になり、複数ワーカーの構成では更新のたびに別のワーカーの値が返ることがあります。ログソースの数値はデータベースにあるので、再起動の影響を受けません。",
    params:
      "ずれのしきい値 {threshold}（detection.max_future_skew_seconds）／測定窓 {window}／アラートまで {after}（detection.sensor_clock_*）",
    empty: "センサーの報告はまだありません",
    emptyHint: "イベントを受け取ると、ここにセンサーが並びます。",
    lastSeen: "最終受信",
    clock: "時計",
    stateUnknown: "不明",
    stateOk: "正常",
    stateAhead: "進んでいる",
    stateBehind: "遅れ",
    alerting: "アラート中",
    alertingTitle: "しきい値を超えた状態が、設定した時間以上続いています",
    unknownHint:
      "測定窓の間にイベントがなく、時計を測れていません。正常という意味ではありません（このサーバーが起動してからの受信が無い場合も同じです）。",
    okHint: "ずれはしきい値以内です。",
    aheadHint: "時計が少なくとも {x} 進んでいます（確実な下限。実際はもっと進んでいるかもしれません）。",
    behindHint:
      "少なくとも {x} 遅れています。センサーの時計の遅れか、配送の遅れか区別できません。エージェント停止後の再送、ログを先頭から読んだ場合、Zeek conn / Suricata flow のように接続の終了時に書かれるログでも同じ値になります。",
    since: "{t} から",
    dataset: "データセット",
    state: "状態",
    offset: "ずれ",
    sinceCol: "いつから",
    events: "件数",
    clamped: "置換",
    clampedTitle: "ingest がタイムスタンプを受信時刻に置き換えた件数（このプロセスが起動してから）",
    logSources: "ログソース",
    logNote:
      "報告時刻はエージェントの時計です（センサーの時計がずれていると、鮮度の判定もずれます）。「欠落」はコピー切り詰め（copytruncate）などで読む前に失われたバイト数で、実際はこれ以上の可能性があります（下限値）。遅れのアラートしきい値は agent.log_lag_alert_bytes（既定 64 MiB）です。",
    source: "ソース",
    reported: "報告",
    stale: "古い",
    staleTitle: "報告が途絶えています（エージェントの停止や、ログソースの設定変更の可能性）",
    lag: "遅れ",
    lagTitle: "ファイルサイズ − 読み込み位置（まだ読んでいないバイト数）",
    lines: "行数",
    linesTitle: "エージェント起動後の累計 / 直近の窓",
    errors: "エラー",
    errorsTitle: "パーサー例外 / 解析不能 / 時刻不正",
    dropped: "欠落",
    droppedTitle: "読む前に失われたバイト数（下限値）",
    startup: "起動時",
    startupUnread: "未読 {n}",
    startupSkipped: "スキップ {n}",
    startupMissed: "欠落 {n} 以上",
    startupMissedUnknown: "欠落: 不明",
    startupRotated: "ローテート前: 未読 {n}",
    startupAt: "報告 {t}",
    noLogs: "ログソースの報告はありません",
    problem: "要確認",
    atLeast: "{x} 以上",
  },
  en: {
    title: "Sensor status",
    desc: "Clock offset per sensor, and lag / loss of the log sources the agent tails.",
    scope:
      "The clock state is measured from events this server (worker) received since {since}. A restart empties it, and with several workers each refresh may be answered by a different one. Log-source numbers are in the database and survive a restart.",
    params:
      "Offset threshold {threshold} (detection.max_future_skew_seconds) / window {window} / alert after {after} (detection.sensor_clock_*)",
    empty: "No sensor has reported yet",
    emptyHint: "Sensors are listed here once events arrive.",
    lastSeen: "Last seen",
    clock: "Clock",
    stateUnknown: "unknown",
    stateOk: "ok",
    stateAhead: "ahead",
    stateBehind: "behind",
    alerting: "alerting",
    alertingTitle: "Beyond the threshold for at least the configured time",
    unknownHint:
      "No event inside the window, so the clock could not be measured. This does not mean it is fine (it is also what you see when nothing arrived since this server started).",
    okHint: "The offset is within the threshold.",
    aheadHint: "The clock is ahead by at least {x} (a certain lower bound; it may be further ahead).",
    behindHint:
      "Behind by at least {x}. A slow sensor clock and late delivery cannot be told apart: replay after an agent outage, a log read from its beginning, and Zeek conn / Suricata flow records written when the connection ends all look the same.",
    since: "since {t}",
    dataset: "Dataset",
    state: "State",
    offset: "Offset",
    sinceCol: "Since",
    events: "Events",
    clamped: "Clamped",
    clampedTitle: "Timestamps ingest replaced with the receive time (since this process started)",
    logSources: "Log sources",
    logNote:
      "The report time is the agent's clock (a sensor with a wrong clock skews the freshness check too). 'Dropped' is bytes lost before they were read (copytruncate etc.); the real number may be higher (lower bound). The lag alert threshold is agent.log_lag_alert_bytes (default 64 MiB).",
    source: "Source",
    reported: "Reported",
    stale: "stale",
    staleTitle: "Reports stopped (agent down, or the log source was reconfigured)",
    lag: "Lag",
    lagTitle: "File size minus read position (bytes not yet read)",
    lines: "Lines",
    linesTitle: "Total since the agent started / last window",
    errors: "Errors",
    errorsTitle: "Parser exceptions / unparsed / bad time",
    dropped: "Dropped",
    droppedTitle: "Bytes lost before they were read (lower bound)",
    startup: "At start",
    startupUnread: "unread {n}",
    startupSkipped: "skipped {n}",
    startupMissed: "lost >= {n}",
    startupMissedUnknown: "lost: unknown",
    startupRotated: "before rotation: unread {n}",
    startupAt: "reported {t}",
    noLogs: "No log-source reports",
    problem: "check",
    atLeast: "{x} or more",
  },
};

type Strings = (typeof strings)["ja"];

function ClockBadge({ s, L }: { s: SensorStatus; L: Strings }) {
  const v = clockVerdict(s);
  const label = { unknown: L.stateUnknown, ok: L.stateOk, ahead: L.stateAhead, behind: L.stateBehind }[
    v.state
  ];
  const tone = v.state === "ok" ? "accent" : v.state === "unknown" ? "neutral" : "warn";
  return (
    <span className="inline-flex items-center gap-1.5">
      <Badge tone={tone}>
        <Clock className="h-3 w-3" aria-hidden />
        {L.clock}: {label}
      </Badge>
      {v.alerting && (
        <Badge tone="danger" title={L.alertingTitle}>
          <TriangleAlert className="h-3 w-3" aria-hidden />
          {L.alerting}
        </Badge>
      )}
    </span>
  );
}

function ClockHint({ s, L, lang }: { s: SensorStatus; L: Strings; lang: Lang }) {
  const v = clockVerdict(s);
  const x = v.offsetSeconds === null ? "" : skewText(v.offsetSeconds, lang);
  const text =
    v.state === "unknown"
      ? L.unknownHint
      : v.state === "ok"
        ? L.okHint
        : v.state === "ahead"
          ? fmt(L.aheadHint, { x })
          : fmt(L.behindHint, { x });
  return <p className="text-xs text-muted">{text}</p>;
}

function DatasetRow({ d, L, lang }: { d: DatasetClockStatus; L: Strings; lang: Lang }) {
  // No sign when the offset rounds to zero seconds ("-0 秒" from e.g. -0.3 s reads as a real skew).
  const roundsToZero = Math.round(Math.abs(d.offset_seconds)) === 0;
  const sign = roundsToZero ? "" : d.offset_seconds > 0 ? "+" : d.offset_seconds < 0 ? "-" : "";
  const mag = skewText(d.offset_seconds, lang);
  // ahead / behind are bounds ("at least"), not exact values.
  const offsetText = d.state === "ok" ? `${sign}${mag}` : `${sign}${fmt(L.atLeast, { x: mag })}`;
  const label = { ok: L.stateOk, ahead: L.stateAhead, behind: L.stateBehind }[d.state] ?? d.state;
  return (
    <TR>
      <TD className="font-mono text-xs">
        <SafeText text={d.dataset} />
      </TD>
      <TD>
        <Badge tone={d.state === "ok" ? "accent" : "warn"}>{label}</Badge>
        {d.alerting && (
          <Badge tone="danger" className="ml-1" title={L.alertingTitle}>
            {L.alerting}
          </Badge>
        )}
      </TD>
      <TD className="whitespace-nowrap font-mono text-xs tabular-nums">{offsetText}</TD>
      <TD className="whitespace-nowrap text-xs">
        {d.since ? <Time iso={d.since} /> : <span className="text-muted">-</span>}
      </TD>
      <TD className="tabular-nums text-xs">{formatNumber(d.events)}</TD>
      <TD className="tabular-nums text-xs" title={L.clampedTitle}>
        {d.clamped_events > 0 ? formatNumber(d.clamped_events) : <span className="text-muted">0</span>}
      </TD>
    </TR>
  );
}

function LogSourceRow({ ls, L, nowMs }: { ls: LogSourceStats; L: Strings; nowMs: number }) {
  const label = useLabel();
  const fresh = logSourceFreshness(ls, nowMs);
  const su = ls.startup;
  const missed = su ? startupMissed(su.missed_bytes) : null;
  return (
    <TR className={cn(logSourceHasProblem(ls) && "bg-sev-medium/5")}>
      <TD className="max-w-[280px]">
        <div className="break-all font-mono text-xs">
          <SafeText text={ls.source} />
        </div>
        {ls.host && (
          <div className="text-[11px] text-muted">
            <SafeText text={ls.host} />
          </div>
        )}
      </TD>
      <TD className="whitespace-nowrap text-xs">
        <span title={ls.reported_at}>{timeAgo(ls.reported_at)}</span>
        {fresh.stale && (
          <Badge tone="warn" className="ml-1" title={L.staleTitle}>
            {L.stale}
          </Badge>
        )}
      </TD>
      <TD className="whitespace-nowrap text-xs tabular-nums" title={L.lagTitle}>
        {bytesText(ls.lag_bytes)}
        <span className="ml-1 text-muted">/ {bytesText(ls.size_bytes)}</span>
      </TD>
      <TD className="whitespace-nowrap text-xs tabular-nums" title={L.linesTitle}>
        {formatNumber(ls.lines)}
        <span className="ml-1 text-muted">/ {formatNumber(ls.lines_window)}</span>
      </TD>
      <TD className="whitespace-nowrap text-xs tabular-nums" title={L.errorsTitle}>
        <span className={cn(ls.errors > 0 && "font-medium text-sev-medium")}>{formatNumber(ls.errors)}</span>
        <span className="text-muted">
          {" "}
          / {formatNumber(ls.unparsed)} / {formatNumber(ls.bad_time)}
        </span>
      </TD>
      <TD className="whitespace-nowrap text-xs tabular-nums" title={L.droppedTitle}>
        {ls.dropped_bytes > 0 ? (
          <span className="font-medium text-sev-medium">≥ {bytesText(ls.dropped_bytes)}</span>
        ) : (
          <span className="text-muted">0</span>
        )}
      </TD>
      <TD className="text-xs">
        {su && missed ? (
          <div className="space-y-0.5">
            <div>
              <Badge>{STARTUP_STATES[su.state] ? label(STARTUP_STATES[su.state]) : su.state}</Badge>
              <span className="ml-1 text-muted">{fmt(L.startupAt, { t: timeAgo(su.reported_at) })}</span>
            </div>
            <div className="text-muted">
              {fmt(L.startupUnread, { n: bytesText(su.unread_bytes) })}
              {su.skipped_bytes > 0 && ` / ${fmt(L.startupSkipped, { n: bytesText(su.skipped_bytes) })}`}
            </div>
            <div className={cn(missed.kind === "at_least" ? "font-medium text-sev-medium" : "text-muted")}>
              {missed.kind === "unknown"
                ? L.startupMissedUnknown
                : missed.kind === "at_least"
                  ? fmt(L.startupMissed, { n: bytesText(missed.bytes) })
                  : null}
            </div>
            {su.rotated_unread_bytes != null && su.rotated_unread_bytes > 0 && (
              <div className="text-muted">
                {fmt(L.startupRotated, { n: bytesText(su.rotated_unread_bytes) })}
              </div>
            )}
          </div>
        ) : (
          <span className="text-muted">-</span>
        )}
      </TD>
    </TR>
  );
}

function SensorCard({ s, L, lang, nowMs }: { s: SensorStatus; L: Strings; lang: Lang; nowMs: number }) {
  const problems = s.log_sources.filter(logSourceHasProblem).length;
  return (
    <Card>
      <CardHeader
        title={
          <span className="flex flex-wrap items-center gap-2">
            <Mono>
              <SafeText text={s.sensor_id} />
            </Mono>
            <ClockBadge s={s} L={L} />
            {problems > 0 && <Badge tone="warn">{`${L.problem}: ${problems}`}</Badge>}
          </span>
        }
        description={
          <span>
            {L.lastSeen}: <Time iso={s.last_seen} />
          </span>
        }
      />
      <div className="space-y-4 p-4">
        <ClockHint s={s} L={L} lang={lang} />
        {s.datasets.length > 0 && (
          <Table>
            <THead>
              <tr>
                <TH>{L.dataset}</TH>
                <TH>{L.state}</TH>
                <TH>{L.offset}</TH>
                <TH>{L.sinceCol}</TH>
                <TH>{L.events}</TH>
                <TH>{L.clamped}</TH>
              </tr>
            </THead>
            <TBody>
              {s.datasets.map((d) => (
                <DatasetRow key={d.dataset} d={d} L={L} lang={lang} />
              ))}
            </TBody>
          </Table>
        )}
        <div>
          <h4 className="mb-1.5 flex items-center gap-1.5 text-xs font-semibold text-muted">
            <FileText className="h-3.5 w-3.5" aria-hidden />
            {L.logSources} ({s.log_sources.length})
          </h4>
          {s.log_sources.length === 0 ? (
            <p className="text-xs text-muted">{L.noLogs}</p>
          ) : (
            <Table>
              <THead>
                <tr>
                  <TH>{L.source}</TH>
                  <TH>{L.reported}</TH>
                  <TH title={L.lagTitle}>{L.lag}</TH>
                  <TH title={L.linesTitle}>{L.lines}</TH>
                  <TH title={L.errorsTitle}>{L.errors}</TH>
                  <TH title={L.droppedTitle}>{L.dropped}</TH>
                  <TH>{L.startup}</TH>
                </tr>
              </THead>
              <TBody>
                {s.log_sources.map((ls) => (
                  <LogSourceRow key={`${ls.host ?? ""}|${ls.source}`} ls={ls} L={L} nowMs={nowMs} />
                ))}
              </TBody>
            </Table>
          )}
        </div>
      </div>
    </Card>
  );
}

export function SensorsPanel() {
  const L = useLocal(strings);
  const { lang } = useLang();
  const nowMs = useNow(30_000);
  const q = useApiQuery<SensorStatusResponse>(["sensors", "status"], "/sensors/status", undefined, {
    refetchInterval: 30_000,
  });
  const d = q.data;
  return (
    <div className="space-y-3">
      <div>
        <h2 className="text-sm font-semibold">{L.title}</h2>
        <p className="text-xs text-muted">{L.desc}</p>
      </div>
      <DataState
        loading={q.isLoading}
        error={q.error}
        empty={!!d && d.sensors.length === 0}
        emptyTitle={L.empty}
        emptyHint={L.emptyHint}
        onRetry={() => q.refetch()}
        className="p-4"
      >
        {d && (
          <div className="space-y-3">
            <Notice tone="neutral">
              <p>{fmt(L.scope, { since: formatDateTime(d.observing_since) })}</p>
              <p className="mt-1">
                {fmt(L.params, {
                  threshold: skewText(d.threshold_seconds, lang),
                  window: skewText(d.window_seconds, lang),
                  after: skewText(d.alert_after_seconds, lang),
                })}
              </p>
              <p className="mt-1">{L.logNote}</p>
            </Notice>
            {d.sensors.map((s) => (
              <SensorCard key={s.sensor_id} s={s} L={L} lang={lang} nowMs={nowMs} />
            ))}
          </div>
        )}
      </DataState>
    </div>
  );
}
