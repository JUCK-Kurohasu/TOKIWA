/**
 * Read-access log (admin): who looked at events / sessions / alerts / incidents / LLM calls / deception trips, with
 * which filter, how many items. Identical reads of one reader within a 5-minute window are one row (hits / items).
 * GET /api/v1/audit/access?actor&route(exact or prefix ending *)&target&since (audit #167, #235).
 */
import { Eye, Filter, RotateCcw } from "lucide-react";
import { type FormEvent, useState } from "react";
import type { Page } from "@/api/types";
import type { AccessLogEntry } from "@/api/types-p10";
import { Mono } from "@/components/common";
import { DataState, RowsSkeleton } from "@/components/common/DataState";
import { PagerBar } from "@/components/common/PagerBar";
import { Time } from "@/components/common/Time";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Input,
  Select,
  Table,
  TBody,
  TD,
  TH,
  THead,
  TR,
} from "@/components/ui";
import { useApiQuery } from "@/hooks/useApi";
import { formatNumber } from "@/lib/format";
import { useLocal } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { accessParams, filterSummary, formatSpan, sinceFromHours, windowSeconds } from "./accessLog";

const strings = {
  ja: {
    title: "閲覧記録",
    desc: "誰が・どの画面を・どの条件で・何件見たか（同じ利用者・同じ条件の閲覧は 5 分ごとに 1 行にまとめます。新しい順）",
    actor: "利用者",
    route: "画面（例 alerts.* ）",
    routeCol: "画面",
    target: "対象 ID",
    since: "期間",
    all: "すべて",
    h1: "直近 1 時間",
    h24: "直近 24 時間",
    d7: "直近 7 日",
    apply: "絞り込み",
    reset: "解除",
    time: "最初の閲覧",
    role: "ロール",
    filter: "条件",
    hits: "回数",
    items: "件数",
    window: "窓",
    none: "閲覧記録はありません",
  },
  en: {
    title: "Read access",
    desc: "Who viewed what, with which filter and how many items. Identical reads by one reader within 5 minutes are one row (newest first).",
    actor: "Actor",
    route: "Route (e.g. alerts.*)",
    routeCol: "Route",
    target: "Target ID",
    since: "Period",
    all: "All",
    h1: "Last hour",
    h24: "Last 24 hours",
    d7: "Last 7 days",
    apply: "Filter",
    reset: "Reset",
    time: "First read",
    role: "Role",
    filter: "Filter",
    hits: "Reads",
    items: "Items",
    window: "Window",
    none: "No read access recorded",
  },
};

const EMPTY = { actor: "", route: "", target: "", sinceHours: 0 };

export function AccessTab() {
  const L = useLocal(strings);
  const [draft, setDraft] = useState(EMPTY);
  const [applied, setApplied] = useState({ actor: "", route: "", target: "", since: "" });
  const [offset, setOffset] = useState(0);
  const [limit, setLimit] = useState(50);
  const params = accessParams(applied, limit, offset);
  const q = useApiQuery<Page<AccessLogEntry>>(["audit-access", params], "/audit/access", params, {
    keepPrevious: true,
  });
  const filtered = !!(applied.actor || applied.route || applied.target || applied.since);

  function submit(e: FormEvent) {
    e.preventDefault();
    setApplied({
      actor: draft.actor,
      route: draft.route,
      target: draft.target,
      since: sinceFromHours(draft.sinceHours),
    });
    setOffset(0);
  }

  return (
    <Card>
      <CardHeader
        title={L.title}
        description={L.desc}
        actions={
          <form onSubmit={submit} className="flex flex-wrap items-center gap-1.5">
            <Input
              value={draft.actor}
              onChange={(e) => setDraft({ ...draft, actor: e.target.value })}
              placeholder={L.actor}
              aria-label={L.actor}
              className="h-7 w-28 text-xs"
            />
            <Input
              value={draft.route}
              onChange={(e) => setDraft({ ...draft, route: e.target.value })}
              placeholder={L.route}
              aria-label={L.route}
              className="h-7 w-40 font-mono text-xs"
            />
            <Input
              value={draft.target}
              onChange={(e) => setDraft({ ...draft, target: e.target.value })}
              placeholder={L.target}
              aria-label={L.target}
              className="h-7 w-32 font-mono text-xs"
            />
            <Select
              value={String(draft.sinceHours)}
              onChange={(e) => setDraft({ ...draft, sinceHours: Number(e.target.value) })}
              aria-label={L.since}
              className="h-7 w-32 text-xs"
            >
              <option value="0">{L.all}</option>
              <option value="1">{L.h1}</option>
              <option value="24">{L.h24}</option>
              <option value="168">{L.d7}</option>
            </Select>
            <Button type="submit" size="sm" variant="outline">
              <Filter className="h-3.5 w-3.5" />
              {L.apply}
            </Button>
            {filtered && (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  setDraft(EMPTY);
                  setApplied({ actor: "", route: "", target: "", since: "" });
                  setOffset(0);
                }}
              >
                <RotateCcw className="h-3.5 w-3.5" />
                {L.reset}
              </Button>
            )}
          </form>
        }
      />
      <DataState
        loading={q.isLoading}
        error={q.error}
        empty={!!q.data && q.data.items.length === 0}
        emptyTitle={L.none}
        emptyIcon={<Eye className="h-6 w-6 opacity-60" />}
        skeleton={<RowsSkeleton rows={6} className="p-4" />}
        onRetry={() => q.refetch()}
        className="p-4"
      >
        <div className={cn("transition-opacity", q.isFetching && !q.isLoading && "opacity-70")}>
          <Table>
            <THead>
              <tr>
                <TH>{L.time}</TH>
                <TH>{L.actor}</TH>
                <TH>{L.routeCol}</TH>
                <TH>{L.target}</TH>
                <TH>{L.filter}</TH>
                <TH className="text-right">{L.hits}</TH>
                <TH className="text-right">{L.items}</TH>
                <TH>{L.window}</TH>
              </tr>
            </THead>
            <TBody>
              {(q.data?.items ?? []).map((e) => (
                <TR key={e.id}>
                  <TD className="whitespace-nowrap text-xs">
                    <Time iso={e.created_at} />
                  </TD>
                  <TD className="text-sm">
                    {e.actor}
                    {e.role && (
                      <Badge tone="neutral" className="ml-1.5">
                        {e.role}
                      </Badge>
                    )}
                  </TD>
                  <TD>
                    <Mono>{e.route}</Mono>
                  </TD>
                  <TD className="max-w-[220px] truncate">
                    <Mono className="text-muted">{e.target ?? "-"}</Mono>
                  </TD>
                  <TD className="max-w-[320px] truncate">
                    <span className="font-mono text-xs text-muted" title={filterSummary(e.filters)}>
                      {filterSummary(e.filters) || "-"}
                    </span>
                  </TD>
                  <TD className="text-right tabular-nums">{formatNumber(e.hits)}</TD>
                  <TD className="text-right tabular-nums">{formatNumber(e.items)}</TD>
                  <TD className="whitespace-nowrap text-xs text-muted">{formatSpan(windowSeconds(e))}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </div>
        {q.data && (
          <PagerBar
            className="border-t border-line px-4 py-2"
            total={q.data.total}
            limit={limit}
            offset={offset}
            busy={q.isFetching}
            onOffset={setOffset}
            onLimit={(n) => {
              setLimit(n);
              setOffset(0);
            }}
          />
        )}
      </DataState>
    </Card>
  );
}
