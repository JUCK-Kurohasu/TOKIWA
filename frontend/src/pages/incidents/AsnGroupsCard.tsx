/**
 * An incident's source addresses grouped by ASN (GET /incidents/{id}/asn-groups, issue #250).
 *
 * Display only: an ASN can hold millions of unrelated users, so the card never offers an action on a group and
 * never says "same actor". It only shows which addresses sit in the same network operator's space (the point is
 * addresses spread over several /24s that still belong together as far as the data can tell).
 * Hidden while loading, when the request failed and when there is nothing to group.
 */
import { useQuery } from "@tanstack/react-query";
import { Network, TriangleAlert } from "lucide-react";
import { api } from "@/api/client";
import type { AsnGroups } from "@/api/types-asn";
import { Mono } from "@/components/common";
import { fmt } from "@/components/common/opsLabels";
import { SafeText } from "@/components/common/SafeText";
import { Card, CardBody, CardHeader } from "@/components/ui";
import { useLocal } from "@/lib/i18n";

const strings = {
  ja: {
    title: "ASN ごとの送信元",
    description:
      "表示のみ。同じ ASN には無関係な利用者が大勢いるため、同一の攻撃者を意味しません（対処の根拠にはしません）。",
    notConfigured: "ASN データは未設定です（detection.asn_csv_files）。",
    loadFailed: "ASN データを読み込めませんでした。サーバーのログを確認してください。",
    group: "AS{asn}",
    addresses: "{n} アドレス",
    unknown: "ASN 不明（データに無い範囲）",
    truncated: "アドレスが多いため、先頭 {n} 件だけを調べました。",
  },
  en: {
    title: "Sources by ASN",
    description:
      "Display only. One ASN holds many unrelated users, so it does not mean the same actor (and is never a basis for a response).",
    notConfigured: "ASN data is not configured (detection.asn_csv_files).",
    loadFailed: "ASN data could not be loaded. Check the server log.",
    group: "AS{asn}",
    addresses: "{n} addresses",
    unknown: "ASN unknown (not in the data)",
    truncated: "Only the first {n} addresses were looked up.",
  },
};

/** The server's cap on looked-up addresses (api/routes/incident_asn.py MAX_ADDRESSES). */
const MAX_ADDRESSES = 2000;

/** Presentation only (no data fetching), so it can be rendered in a test. */
export function AsnGroupsView({ data }: { data: AsnGroups }) {
  const L = useLocal(strings);
  if (!data.available) {
    if (data.reason === "not_configured") {
      return <p className="px-1 text-xs text-muted">{L.notConfigured}</p>;
    }
    if (data.reason === "load_failed") {
      return (
        <div className="flex items-center gap-2 rounded-md border border-sev-medium/40 bg-sev-medium/10 px-3 py-2 text-xs">
          <TriangleAlert className="h-4 w-4 shrink-0" aria-hidden />
          {L.loadFailed}
        </div>
      );
    }
    return null; // still loading
  }
  if (data.groups.length === 0 && data.unknown.length === 0) return null;
  return (
    <Card>
      <CardHeader
        title={
          <span className="flex items-center gap-2">
            <Network className="h-4 w-4" aria-hidden />
            {L.title}
          </span>
        }
        description={L.description}
      />
      <CardBody className="space-y-3">
        {data.groups.map((g) => (
          <div key={g.asn} className="space-y-1">
            <div className="flex flex-wrap items-baseline gap-x-2 text-sm">
              <span className="font-medium text-accent">{fmt(L.group, { asn: g.asn })}</span>
              {g.asn_org && <SafeText text={g.asn_org} className="text-muted" />}
              <span className="text-xs text-muted">{fmt(L.addresses, { n: g.ips.length })}</span>
            </div>
            <div className="flex flex-wrap gap-x-3 gap-y-0.5">
              {g.ips.map((ip) => (
                <Mono key={ip}>{ip}</Mono>
              ))}
            </div>
          </div>
        ))}
        {data.unknown.length > 0 && (
          <div className="space-y-1">
            <div className="text-sm text-muted">{L.unknown}</div>
            <div className="flex flex-wrap gap-x-3 gap-y-0.5">
              {data.unknown.map((ip) => (
                <Mono key={ip}>{ip}</Mono>
              ))}
            </div>
          </div>
        )}
        {data.truncated && <p className="text-xs text-muted">{fmt(L.truncated, { n: MAX_ADDRESSES })}</p>}
        {data.attribution && (
          <p className="border-t border-line pt-2 text-xs text-muted">
            <SafeText text={data.attribution} />
          </p>
        )}
      </CardBody>
    </Card>
  );
}

export function AsnGroupsCard({ incidentId }: { incidentId: string }) {
  const q = useQuery({
    queryKey: ["incidents", "asn-groups", incidentId],
    queryFn: () => api.get<AsnGroups>(`/incidents/${encodeURIComponent(incidentId)}/asn-groups`),
    enabled: !!incidentId,
    staleTime: 60_000,
  });
  if (!q.data) return null; // loading or failed: this card is a hint, not an error state
  return <AsnGroupsView data={q.data} />;
}
