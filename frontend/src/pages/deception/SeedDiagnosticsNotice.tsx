/**
 * What the start-up seeding of the default decoys left out or could not check (GET /deception/diagnostics, audit #226).
 * Silent when there is nothing to say (both lists empty), while loading and when the request failed: it is a hint,
 * not an error state.
 */
import { Info, TriangleAlert } from "lucide-react";
import type { DeceptionDiagnostics, DeceptionSeedSkip } from "@/api/types-p9-decoy";
import { Mono } from "@/components/common";
import { Notice } from "@/components/common/OpsKit";
import { fmt } from "@/components/common/opsLabels";
import { SafeText } from "@/components/common/SafeText";
import { Time } from "@/components/common/Time";
import { formatNumber } from "@/lib/format";
import { useLocal } from "@/lib/i18n";

const strings = {
  ja: {
    skippedTitle: "既定のデコイ {n} 件を作成しませんでした（上流がそのパスに応答していたため）",
    skippedBody:
      "デコイは全員に返されるため、上流が実際に応答しているパスには作りません。次の起動で再確認します。それでも必要なら「作成」から同じパスを作り、確認で「それでも作成する」を選べます。",
    skippedCount: "上流の応答 {n} 件",
    skippedAtLeast: "上流の応答 {n} 件以上",
    status: "ステータス {n}",
    lastSeen: "最後",
    unverifiedTitle: "既定のデコイ {n} 件は、上流の応答を確認できないまま作成しました",
    unverifiedBody:
      "確認期間内に Gate から gate.http が 1 件も届いていないため、上流がこれらのパス（下記）に応答しているか確かめられませんでした。Gate の接続を確認してください。",
  },
  en: {
    skippedTitle: "{n} default decoy(s) were not created (the upstream answers the path)",
    skippedBody:
      "A decoy is answered for every visitor, so none is created on a path the upstream really serves. It is checked again at the next start. If you still want one, create the same path with Create and choose Create anyway.",
    skippedCount: "{n} upstream answer(s)",
    skippedAtLeast: "at least {n} upstream answer(s)",
    status: "status {n}",
    lastSeen: "latest",
    unverifiedTitle: "{n} default decoy(s) were created without being checked against the upstream",
    unverifiedBody:
      "The Gate reported no gate.http event in the check window, so it could not be verified whether the upstream answers these paths (listed below). Check that the Gate is connected.",
  },
};

/** True when there is something to show: used by the page and pinned by the tests. */
export function hasSeedDiagnostics(d: DeceptionDiagnostics | undefined | null): d is DeceptionDiagnostics {
  return !!d && (d.seed_skipped.length > 0 || d.seed_unverified.length > 0);
}

function SkipRow({ s, L }: { s: DeceptionSeedSkip; L: (typeof strings)["ja"] }) {
  const count = fmt(s.at_least ? L.skippedAtLeast : L.skippedCount, { n: formatNumber(s.upstream_events) });
  return (
    <li className="flex flex-wrap items-baseline gap-x-2">
      <Mono>
        <SafeText text={s.path} />
      </Mono>
      <span>
        <SafeText text={s.name} />
      </span>
      <span className="text-muted">
        {count}, {fmt(L.status, { n: s.last_status })}, {L.lastSeen} <Time iso={s.last_seen} />
      </span>
    </li>
  );
}

export function SeedDiagnosticsNotice({
  diagnostics,
}: {
  diagnostics: DeceptionDiagnostics | undefined | null;
}) {
  const L = useLocal(strings);
  if (!hasSeedDiagnostics(diagnostics)) return null;
  const { seed_skipped: skipped, seed_unverified: unverified } = diagnostics;
  return (
    <div className="space-y-2">
      {skipped.length > 0 && (
        <Notice
          tone="warn"
          icon={<TriangleAlert className="h-4 w-4 text-sev-medium" aria-hidden />}
          title={fmt(L.skippedTitle, { n: skipped.length })}
        >
          <p>{L.skippedBody}</p>
          <ul className="mt-1 space-y-0.5">
            {skipped.map((s) => (
              <SkipRow key={`${s.kind}:${s.path}`} s={s} L={L} />
            ))}
          </ul>
        </Notice>
      )}
      {unverified.length > 0 && (
        <Notice
          tone="neutral"
          icon={<Info className="h-4 w-4 text-muted" aria-hidden />}
          title={fmt(L.unverifiedTitle, { n: unverified.length })}
        >
          <p>{L.unverifiedBody}</p>
          <ul className="mt-1 flex flex-wrap gap-x-3">
            {unverified.map((p) => (
              <li key={p}>
                <Mono>
                  <SafeText text={p} />
                </Mono>
              </li>
            ))}
          </ul>
        </Notice>
      )}
    </div>
  );
}
