/** Per-rule false-positive rate (#209): how many alerts of each rule analysts marked false_positive. */
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "@/api/client";
import type { RuleFalsePositiveRates } from "@/api/types-fp-rates";
import { ApiErrorState } from "@/components/common/QueryView";
import { Card, EmptyState, Select, Table, TBody, TD, TH, THead, TR } from "@/components/ui";
import { useLocal } from "@/lib/i18n";

const strings = {
  ja: {
    title: "ルールごとの誤検知率",
    days: "直近 {n} 日",
    rule: "ルール",
    total: "アラート",
    fp: "誤検知",
    rate: "誤検知率",
    closedRate: "クローズ済みのうち",
    empty: "この期間のアラートはありません",
    note: "分析者が「誤検知」にした件数だけを数えます。誤検知にされないまま閉じた・未確認のアラートは数えないため、この率は実際より低く出ます。",
  },
  en: {
    title: "False-positive rate per rule",
    days: "Last {n} days",
    rule: "Rule",
    total: "Alerts",
    fp: "False positives",
    rate: "FP rate",
    closedRate: "Of closed alerts",
    empty: "No alerts in this window",
    note: "Counts only alerts an analyst marked false positive. Alerts closed without that mark, or never reviewed, are not counted, so the rate is a lower bound.",
  },
};

const pct = (v: number) => `${(v * 100).toFixed(v > 0 && v < 0.1 ? 1 : 0)}%`;

export function FalsePositiveRatesCard() {
  const L = useLocal(strings);
  const [days, setDays] = useState(30);
  const q = useQuery({
    queryKey: ["stats", "false-positive-rates", days],
    queryFn: () => api.get<RuleFalsePositiveRates>("/stats/false-positive-rates", { days, limit: 100 }),
    refetchInterval: 120_000,
  });
  return (
    <Card>
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line p-3">
        <h3 className="text-sm font-medium">{L.title}</h3>
        <Select aria-label={L.title} value={days} onChange={(e) => setDays(Number(e.target.value))}>
          {[7, 30, 90].map((n) => (
            <option key={n} value={n}>
              {L.days.replace("{n}", String(n))}
            </option>
          ))}
        </Select>
      </div>
      {q.error ? (
        <ApiErrorState error={q.error} />
      ) : !q.data || q.data.items.length === 0 ? (
        <EmptyState title={q.isLoading ? "…" : L.empty} />
      ) : (
        <Table>
          <THead>
            <tr>
              <TH>{L.rule}</TH>
              <TH>{L.total}</TH>
              <TH>{L.fp}</TH>
              <TH>{L.rate}</TH>
              <TH>{L.closedRate}</TH>
            </tr>
          </THead>
          <TBody>
            {q.data.items.map((r) => (
              <TR key={r.rule_id}>
                <TD className="font-mono text-xs">{r.rule_id}</TD>
                <TD className="tabular-nums">{r.total}</TD>
                <TD className="tabular-nums">{r.false_positive}</TD>
                <TD className="tabular-nums">{pct(r.rate)}</TD>
                <TD className="tabular-nums text-muted">
                  {r.closed_rate === null ? "-" : pct(r.closed_rate)}
                </TD>
              </TR>
            ))}
          </TBody>
        </Table>
      )}
      <p className="p-3 text-xs text-muted">{L.note}</p>
    </Card>
  );
}
