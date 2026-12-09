/**
 * Readiness (GET /health/ready) and data retention (GET /retention/status) on the system tab (admin).
 *
 * Readiness lists whatever checks the server returns (names are not fixed). Retention shows the policy, how full the
 * storage is, the last purge run, and, only when asked, a dry-run count of what the next purge would remove
 * (`?plan=true` reads many tables and can take up to a minute, so it is never fetched automatically).
 */
import { useMutation } from "@tanstack/react-query";
import { Calculator, HeartPulse, RefreshCw, Trash2 } from "lucide-react";
import { api } from "@/api/client";
import type { ReadyCheck, ReadyResponse, RetentionReport, RetentionStatus } from "@/api/types";
import type { HealthResponse } from "@/api/types-p9-decoy";
import { Mono } from "@/components/common";
import { DataState } from "@/components/common/DataState";
import { Notice } from "@/components/common/OpsKit";
import { fmt } from "@/components/common/opsLabels";
import { SafeText } from "@/components/common/SafeText";
import { Time } from "@/components/common/Time";
import { Badge, Button, Card, CardHeader, Spinner, Table, TBody, TD, TH, THead, TR } from "@/components/ui";
import { errorMessage, useApiQuery } from "@/hooks/useApi";
import { formatNumber } from "@/lib/format";
import { useLocal } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { bytesText } from "../hosts/sensorStatus";
import {
  type CheckEntry,
  checkDetail,
  checkEntries,
  checkTone,
  isDaysKey,
  mergeHealthChecks,
  orderSettings,
  overallStatus,
} from "./systemStatus";

const strings = {
  ja: {
    readyTitle: "稼働状態（readiness）",
    readyDesc:
      "このサーバーがいまテレメトリを受け付けられるか。呼ぶたびに DB へ小さな書き込みを 1 回行います（自動更新は 60 秒ごと）。",
    refresh: "更新",
    ok: "正常",
    degraded: "縮退",
    warning: "注意",
    overallDegraded:
      "いずれかのチェックが縮退（degraded）です。詳細は各チェックを確認してください。再起動で直るとは限りません（ディスク容量不足など）。",
    overallWarning:
      "注意（warning）のチェックがあります。動作はしていますが、各チェックの内容を確認してください。",
    overallOk: "すべてのチェックが正常です。",
    noChecks: "チェックが返されませんでした",
    unknownStatus: "不明",
    yes: "はい",
    no: "いいえ",
    retTitle: "データ保持（retention）",
    retDesc: "古いデータの定期削除と、容量逼迫時の動作。状態は管理者のみ参照できます。",
    enabled: "有効",
    disabled: "無効（定期削除は行われません）",
    capacity: "容量",
    source: "測定方法",
    free: "空き",
    freeUnknown: "測定できていません",
    freeUnknownHint:
      "SQLite 以外ではアプリからディスクが見えないため、retention.max_db_mb（DB サイズの上限）か retention.disk_path（同じボリュームのパス）を設定してください。設定がなければ「圧迫」「縮退」は判定されません。",
    dbSize: "DB サイズ",
    diskFree: "ディスク空き",
    reusable: "再利用可能（SQLite の空きページ）",
    measured: "測定時刻",
    pressure: "圧迫: 短い保持期間に切替中",
    pressureTitle: "retention.pressure_* の保持期間で削除します",
    degradedBadge: "縮退: 本文を保存していません",
    degradedTitle: "新しいイベントは raw・リクエスト本文・ヘッダ・LLM プロンプトを保存せずに記録されます",
    lastRun: "最終実行",
    noRun: "実行の記録がありません。",
    noRunDelay: "起動後 {n} 分は最初の削除を待つ設定です（retention.initial_delay_minutes）。",
    runPressure: "圧迫時の保持期間で実行",
    runRemoved: "削除 / 本文消去",
    runNothing: "対象なし",
    runProtected: "保護されて残った件数",
    reclaim: "領域の回収",
    plan: "削除予定の試算",
    planButton: "試算する",
    planHint:
      "いま削除を実行した場合の件数を数えます（何も削除しません）。多くのテーブルを読むため、大きな DB では最大 60 秒ほどかかります。",
    planRunning: "試算中…",
    planResult: "試算結果（実行時刻）",
    planTotal: "合計 {n} 件",
    step: "対象",
    action: "動作",
    days: "保持",
    cutoff: "この日時より前",
    rows: "件数",
    protectedCol: "保護",
    truncated: "時間切れ（残りは次回）",
    actionDelete: "削除",
    actionScrub: "本文を消去",
    forever: "無期限",
    daysUnit: "{n} 日",
    settings: "設定値",
    settingsHint:
      "日数が 0 のものは消しません（無期限）。変更はサーバーの設定（TOKIWA_RETENTION__*）で行います。",
  },
  en: {
    readyTitle: "Readiness",
    readyDesc:
      "Can this server take telemetry right now? Each call makes one small write to the database (auto-refresh every 60 s).",
    refresh: "Refresh",
    ok: "ok",
    degraded: "degraded",
    warning: "warning",
    overallDegraded:
      "At least one check is degraded. Look at each check; a restart may not fix it (e.g. a full disk).",
    overallWarning: "At least one check has a warning. It is working, but read what the check says.",
    overallOk: "All checks are ok.",
    noChecks: "No checks were returned",
    unknownStatus: "unknown",
    yes: "yes",
    no: "no",
    retTitle: "Data retention",
    retDesc: "Periodic purge of old data and what happens when storage runs low. Admins only.",
    enabled: "enabled",
    disabled: "disabled (no periodic purge)",
    capacity: "Capacity",
    source: "Measured by",
    free: "Free",
    freeUnknown: "not measured",
    freeUnknownHint:
      "Outside SQLite the app cannot see the disk: set retention.max_db_mb (database size cap) or retention.disk_path (a path on the same volume). Without either, 'pressure' and 'degraded' are never determined.",
    dbSize: "Database size",
    diskFree: "Disk free",
    reusable: "Reusable (SQLite free pages)",
    measured: "Measured",
    pressure: "Pressure: purging with the shorter retention",
    pressureTitle: "Deleting with the retention.pressure_* periods",
    degradedBadge: "Degraded: bodies are not stored",
    degradedTitle: "New events are stored without raw, request body, headers and LLM prompt",
    lastRun: "Last run",
    noRun: "No run is recorded.",
    noRunDelay: "The first purge waits {n} min after the process starts (retention.initial_delay_minutes).",
    runPressure: "ran with the pressure retention",
    runRemoved: "Deleted / scrubbed",
    runNothing: "nothing to do",
    runProtected: "Kept because protected",
    reclaim: "Space reclaim",
    plan: "Estimate of what would be removed",
    planButton: "Estimate",
    planHint:
      "Counts what a purge run would remove now (nothing is deleted). It reads many tables, so on a large database it can take up to a minute.",
    planRunning: "Estimating…",
    planResult: "Estimate (run at)",
    planTotal: "{n} rows in total",
    step: "Target",
    action: "Action",
    days: "Keep",
    cutoff: "Older than",
    rows: "Rows",
    protectedCol: "Protected",
    truncated: "ran out of time (rest next run)",
    actionDelete: "delete",
    actionScrub: "scrub body",
    forever: "for ever",
    daysUnit: "{n} d",
    settings: "Settings",
    settingsHint:
      "Days = 0 means keep for ever. Change them in the server configuration (TOKIWA_RETENTION__*).",
  },
};

type Strings = (typeof strings)["ja"];

function EntryValue({ e, L }: { e: CheckEntry; L: Strings }) {
  switch (e.kind) {
    case "null":
      return <span className="text-muted">-</span>;
    case "bool":
      return <span>{e.value ? L.yes : L.no}</span>;
    case "number":
      return <span className="tabular-nums">{formatNumber(e.value as number)}</span>;
    case "bytes":
      return <span className="tabular-nums">{bytesText(e.value as number)}</span>;
    case "percent":
      return <span className="tabular-nums">{String(e.value)}%</span>;
    case "time":
      return <Time iso={e.value as string} />;
    case "text":
      return <SafeText text={e.value as string} />;
    default:
      return <SafeText text={JSON.stringify(e.value)} className="font-mono" />;
  }
}

function CheckBlock({ name, check, L }: { name: string; check: ReadyCheck; L: Strings }) {
  const status = typeof check.status === "string" ? check.status : "";
  const label =
    status === "ok"
      ? L.ok
      : status === "degraded"
        ? L.degraded
        : status === "warning"
          ? L.warning
          : status
            ? status
            : L.unknownStatus;
  const detail = checkDetail(check);
  return (
    <div className="rounded-md border border-line p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Mono className="text-sm font-medium">{name}</Mono>
        <Badge tone={checkTone(status)}>{status ? <SafeText text={label} /> : label}</Badge>
      </div>
      {detail && (
        <p className={cn("mt-1 text-xs", status === "degraded" ? "text-sev-critical" : "text-sev-medium")}>
          <SafeText text={detail} />
        </p>
      )}
      <dl className="mt-2 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-0.5 text-xs">
        {checkEntries(check).map((e) => (
          <div key={e.key} className="contents">
            <dt className="font-mono text-muted">{e.key}</dt>
            <dd className="min-w-0 break-words">
              <EntryValue e={e} L={L} />
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function ReadinessCard() {
  const L = useLocal(strings);
  const q = useApiQuery<ReadyResponse>(["system", "ready"], "/health/ready", undefined, {
    refetchInterval: 60_000,
  });
  // GET /health (same key and request as the sidebar): only it carries `deception_policy` (#233). Not needed for the
  // card to work, so a failure here just leaves that block out.
  const healthQ = useApiQuery<HealthResponse>(["system", "health"], "/health", undefined, {
    refetchInterval: 30_000,
  });
  const d = q.data;
  const entries = d ? mergeHealthChecks(d.checks, healthQ.data) : [];
  const overall = d ? overallStatus(d.status, entries) : "ok";
  return (
    <Card>
      <CardHeader
        title={
          <span className="flex items-center gap-2">
            <HeartPulse className="h-4 w-4 text-muted" aria-hidden />
            {L.readyTitle}
            {d && (
              <Badge tone={d.status === "ok" || d.status === "degraded" ? checkTone(overall) : "neutral"}>
                {d.status === "ok" || d.status === "degraded"
                  ? overall === "ok"
                    ? L.ok
                    : overall === "warning"
                      ? L.warning
                      : L.degraded
                  : L.unknownStatus}
              </Badge>
            )}
          </span>
        }
        description={L.readyDesc}
        actions={
          <Button size="sm" variant="outline" onClick={() => q.refetch()} disabled={q.isFetching}>
            <RefreshCw className={cn("h-3.5 w-3.5", q.isFetching && "animate-spin")} aria-hidden />
            {L.refresh}
          </Button>
        }
      />
      <DataState loading={q.isLoading} error={q.error} onRetry={() => q.refetch()} className="p-4">
        {d && (
          <div className="space-y-3 p-4">
            {overall === "degraded" ? (
              <Notice tone="warn">{L.overallDegraded}</Notice>
            ) : overall === "warning" ? (
              <Notice tone="warn">{L.overallWarning}</Notice>
            ) : (
              <p className="text-xs text-muted">{L.overallOk}</p>
            )}
            {entries.length === 0 ? (
              <p className="text-xs text-muted">{L.noChecks}</p>
            ) : (
              <div className="grid gap-3 lg:grid-cols-2">
                {entries.map(([name, check]) => (
                  <CheckBlock key={name} name={name} check={check} L={L} />
                ))}
              </div>
            )}
          </div>
        )}
      </DataState>
    </Card>
  );
}

function SettingValue({ k, v, L }: { k: string; v: unknown; L: Strings }) {
  if (isDaysKey(k) && typeof v === "number") return <>{v === 0 ? L.forever : fmt(L.daysUnit, { n: v })}</>;
  if (v === null || v === undefined) return <span className="text-muted">-</span>;
  if (typeof v === "boolean") return <>{v ? L.yes : L.no}</>;
  if (typeof v === "number") return <span className="tabular-nums">{formatNumber(v)}</span>;
  if (typeof v === "string") return <SafeText text={v} />;
  return <SafeText text={JSON.stringify(v)} className="font-mono" />;
}

function StepsTable({ report, L }: { report: RetentionReport; L: Strings }) {
  const steps = report.steps ?? [];
  return (
    <Table>
      <THead>
        <tr>
          <TH>{L.step}</TH>
          <TH>{L.action}</TH>
          <TH>{L.days}</TH>
          <TH className="hidden lg:table-cell">{L.cutoff}</TH>
          <TH>{L.rows}</TH>
          <TH>{L.protectedCol}</TH>
        </tr>
      </THead>
      <TBody>
        {steps.map((s) => (
          <TR key={s.name} className={cn(s.days === 0 && "opacity-60")}>
            <TD className="font-mono text-xs">{s.name}</TD>
            <TD className="text-xs">{s.action === "scrub" ? L.actionScrub : L.actionDelete}</TD>
            <TD className="text-xs">{s.days === 0 ? L.forever : fmt(L.daysUnit, { n: s.days })}</TD>
            <TD className="hidden whitespace-nowrap text-xs lg:table-cell">
              {s.cutoff ? <Time iso={s.cutoff} /> : <span className="text-muted">-</span>}
            </TD>
            <TD className="text-xs tabular-nums">
              {formatNumber(s.rows)}
              {s.truncated && (
                <Badge tone="warn" className="ml-1">
                  {L.truncated}
                </Badge>
              )}
            </TD>
            <TD className="text-xs tabular-nums">{s.protected > 0 ? formatNumber(s.protected) : "-"}</TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

export function RetentionCard() {
  const L = useLocal(strings);
  const q = useApiQuery<RetentionStatus>(["system", "retention"], "/retention/status", undefined, {
    refetchInterval: 60_000,
  });
  // Explicit only: ?plan=true counts rows in many tables (up to ~60 s on the server).
  const plan = useMutation({
    mutationFn: () => api.get<RetentionStatus>("/retention/status", { plan: true }),
  });
  const d = q.data;
  const cap = d?.capacity;
  const planned = plan.data?.plan;
  const initialDelay =
    typeof d?.settings?.initial_delay_minutes === "number" ? d.settings.initial_delay_minutes : null;
  const last = d?.last_run ?? null;
  return (
    <Card>
      <CardHeader
        title={
          <span className="flex items-center gap-2">
            <Trash2 className="h-4 w-4 text-muted" aria-hidden />
            {L.retTitle}
            {d && <Badge tone={d.enabled ? "accent" : "warn"}>{d.enabled ? L.enabled : L.disabled}</Badge>}
          </span>
        }
        description={L.retDesc}
      />
      <DataState loading={q.isLoading} error={q.error} onRetry={() => q.refetch()} className="p-4">
        {d && cap && (
          <div className="space-y-4 p-4">
            <section className="space-y-2">
              <h4 className="text-xs font-semibold text-muted">{L.capacity}</h4>
              <div className="flex flex-wrap gap-1.5">
                {cap.pressure && (
                  <Badge tone="warn" title={L.pressureTitle}>
                    {L.pressure}
                  </Badge>
                )}
                {cap.degraded && (
                  <Badge tone="danger" title={L.degradedTitle}>
                    {L.degradedBadge}
                  </Badge>
                )}
              </div>
              <dl className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-3 lg:grid-cols-5">
                <div>
                  <dt className="text-muted">{L.free}</dt>
                  <dd className="mt-0.5 text-sm tabular-nums">
                    {cap.free_percent === null ? (
                      <span className="text-muted">{L.freeUnknown}</span>
                    ) : (
                      `${cap.free_percent}%`
                    )}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">{L.source}</dt>
                  <dd className="mt-0.5 font-mono">
                    <SafeText text={cap.source} />
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">{L.dbSize}</dt>
                  <dd className="mt-0.5 tabular-nums">{bytesText(cap.db_bytes)}</dd>
                </div>
                <div>
                  <dt className="text-muted">{L.diskFree}</dt>
                  <dd className="mt-0.5 tabular-nums">
                    {bytesText(cap.disk_free_bytes)}
                    {cap.disk_total_bytes != null && (
                      <span className="text-muted"> / {bytesText(cap.disk_total_bytes)}</span>
                    )}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">{L.reusable}</dt>
                  <dd className="mt-0.5 tabular-nums">{bytesText(cap.reusable_bytes)}</dd>
                </div>
              </dl>
              {cap.free_percent === null && <p className="text-xs text-muted">{L.freeUnknownHint}</p>}
              <p className="text-[11px] text-muted">
                {L.measured}: <Time iso={cap.measured_at} />
              </p>
            </section>

            <section className="space-y-2">
              <h4 className="text-xs font-semibold text-muted">{L.lastRun}</h4>
              {last ? (
                <>
                  <p className="text-xs">
                    <Time iso={last.started_at} />
                    {last.pressure && (
                      <Badge tone="warn" className="ml-2">
                        {L.runPressure}
                      </Badge>
                    )}
                  </p>
                  {last.steps.some((s) => s.rows > 0 || s.protected > 0) ? (
                    <StepsTable
                      report={{ ...last, steps: last.steps.filter((s) => s.rows > 0 || s.protected > 0) }}
                      L={L}
                    />
                  ) : (
                    <p className="text-xs text-muted">{L.runNothing}</p>
                  )}
                  {last.reclaim && (
                    <p className="text-xs text-muted">
                      {L.reclaim}: <SafeText text={last.reclaim} />
                    </p>
                  )}
                </>
              ) : (
                <p className="text-xs text-muted">
                  {L.noRun} {initialDelay ? fmt(L.noRunDelay, { n: initialDelay }) : ""}
                </p>
              )}
            </section>

            <section className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h4 className="text-xs font-semibold text-muted">{L.plan}</h4>
                <Button size="sm" variant="outline" onClick={() => plan.mutate()} disabled={plan.isPending}>
                  {plan.isPending ? (
                    <Spinner className="h-3.5 w-3.5" />
                  ) : (
                    <Calculator className="h-3.5 w-3.5" aria-hidden />
                  )}
                  {plan.isPending ? L.planRunning : L.planButton}
                </Button>
              </div>
              <p className="text-xs text-muted">{L.planHint}</p>
              {plan.error ? <p className="text-xs text-sev-critical">{errorMessage(plan.error)}</p> : null}
              {planned && (
                <div className="space-y-1.5">
                  <p className="text-xs font-medium">
                    {L.planResult}: <Time iso={planned.started_at} /> ·{" "}
                    {fmt(L.planTotal, { n: formatNumber(planned.steps.reduce((n, s) => n + s.rows, 0)) })}
                  </p>
                  <StepsTable report={planned} L={L} />
                </div>
              )}
            </section>

            <details className="text-xs">
              <summary className="cursor-pointer text-muted hover:text-fg">{L.settings}</summary>
              <p className="mt-1 text-muted">{L.settingsHint}</p>
              <dl className="mt-2 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-0.5">
                {orderSettings(d.settings ?? {}).map(([k, v]) => (
                  <div key={k} className="contents">
                    <dt className="font-mono text-muted">{k}</dt>
                    <dd className="min-w-0 break-words">
                      <SettingValue k={k} v={v} L={L} />
                    </dd>
                  </div>
                ))}
              </dl>
            </details>
          </div>
        )}
      </DataState>
    </Card>
  );
}
