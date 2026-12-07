/**
 * What an approver should weigh before approving a network response (audit #129 / #186 / #187 / #202), and what
 * happened to an active one (#129 a extensions). Data: `ResponseAction.result`, read by `responseInsight.ts`.
 *
 * Wording rule: these are the server's own observations at proposal time (a snapshot), not verdicts. The
 * X-Forwarded-For flag in particular rests on a label the sender may control, so it is a caution, not a finding.
 */
import { CircleHelp, Network, ShieldAlert, Timer, TriangleAlert, Users } from "lucide-react";
import type { ResponseAction } from "@/api/types";
import { Badge } from "@/components/ui";
import { formatDateTime } from "@/lib/format";
import { useLocal } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { Mono } from "./index";
import { Notice } from "./OpsKit";
import { fmt, formatTtl } from "./opsLabels";
import { type ActionInsight, hasCaution, hasInsight, readActionInsight } from "./responseInsight";
import { SafeText } from "./SafeText";

const strings = {
  ja: {
    xffBadge: "X-Forwarded-For 由来",
    xffBadgeTitle:
      "証拠の送信元アドレスは X-Forwarded-For ヘッダから決まったものです（詐称の可能性があります）",
    impactBadge: "影響が大きい可能性",
    impactBadgeTitle: "影響見積もりがしきい値を超えています（共有アドレスの可能性）",
    nonGateBadge: "Gate を通らない経路あり",
    nonGateBadgeTitle: "この対象は Gate を通らない経路からも観測されています。その経路は遮断されません",
    ttlBadge: "TTL 延長（{n} 回目）",
    ttlBadgeTitle: "同じ対象への遮断が過去にあるため、TTL が段階的に延長されています",
    ttlTitle: "TTL の段階延長",
    ttlApplied:
      "{n} 回目の遮断のため、TTL を {ttl} に延長しています（基本 {base}）。過去 {d} 日に同じ対象への遮断が {p} 回あり、段階は {step} です。",
    ttlAppliedNoStep:
      "{n} 回目の遮断のため、TTL を {ttl} に延長しています（基本 {base}）。過去 {d} 日に同じ対象への遮断が {p} 回あります。",
    ttlAuto:
      "{n} 回目の遮断ですが、自動承認のため TTL は延長していません（基本 {base} のまま）。過去 {d} 日に同じ対象への遮断が {p} 回あります。",
    ttlAutoPending:
      "{n} 回目の遮断ですが、段階延長は適用されていません（提案の時点で自動承認の対象として扱われたため。現在は承認待ちで、TTL は基本の {base} です）。",
    ttlExplicit: "{n} 回目の遮断です。人が TTL を指定したため、延長していません（{base}）。",
    ttlNotLonger: "{n} 回目の遮断です。基本 TTL（{base}）が段階より長いため、延長していません。",
    impactTitle: "影響見積もり",
    impactWindow: "直近 {h} 時間に、このアドレス（範囲）から自サーバーが観測したもの",
    impactSessionsLabel: "他のセッション",
    impactUaLabel: "他の User-Agent",
    impactUsersLabel: "ログインに成功したユーザー",
    impactLimit: "しきい値 {n}",
    impactOver: "超過",
    impactUnknown: "不明",
    impactUnknownHint:
      "ユーザー名と結果が付いた認証イベントがないため、数えられません（0 人という意味ではありません）。",
    impactOwnEvidence: "この提案の証拠に含まれるセッションとその User-Agent は「他の」に数えません。",
    impactTruncated: "集計の上限に達したため、実際の数はこれ以上の可能性があります（下限値）。",
    impactHigh:
      "しきい値を超えているため、ポリシーによる自動承認の対象になりません。公衆 VPN・Tor 出口・クラウド NAT などの共有アドレスの可能性があり、無関係な利用者を巻き込む恐れがあります（そうだと断定はできません）。",
    xffTitle: "X-Forwarded-For 由来の送信元",
    xffBody:
      "この提案の根拠のうち {n} 件（証拠 {of} 件中）は、送信元アドレスを X-Forwarded-For ヘッダから取っています。ヘッダは送信側が自由に書けるため、詐称されている可能性があります。実際の接続元と違うアドレスを遮断しても、攻撃元には効かず、無関係なアドレスを遮断する恐れがあります。",
    xffPeers: "TCP 接続元として記録された値（gate.peer_ip ラベル）",
    xffPeersHint: "この値もテレメトリのラベルから読んだもので、送信側が書き換えられる場合は信用できません。",
    nonGateTitle: "この経路は Gate を通らないので遮断されません",
    nonGateBody:
      "直近 {h} 時間に、この対象は Gate を通らないデータセットにも現れています。この対処は Gate を通る通信にだけ効きます（提案時点の集計）。",
    extTitle: "期限の延長履歴",
    extBody: "新しい証拠が届いたため、有効な対処の期限が延長されました。",
    extRow: "{at}: {from} → {to}",
    extRef: "根拠",
    details: "判断材料（TTL・影響見積もり・注意点）",
  },
  en: {
    xffBadge: "From X-Forwarded-For",
    xffBadgeTitle:
      "The evidence's source address was taken from the X-Forwarded-For header (it can be forged)",
    impactBadge: "Possible wide impact",
    impactBadgeTitle: "The impact estimate is over its limit (the address may be shared)",
    nonGateBadge: "Path outside the Gate",
    nonGateBadgeTitle:
      "This target was also seen on paths that do not go through the Gate; those are not blocked",
    ttlBadge: "TTL extended (block #{n})",
    ttlBadgeTitle: "The target was blocked before, so the TTL follows the escalation steps",
    ttlTitle: "TTL escalation",
    ttlApplied:
      "Block #{n} of this target: the TTL is extended to {ttl} (base {base}). {p} earlier block(s) in the last {d} days; step {step}.",
    ttlAppliedNoStep:
      "Block #{n} of this target: the TTL is extended to {ttl} (base {base}). {p} earlier block(s) in the last {d} days.",
    ttlAuto:
      "Block #{n} of this target, but it is auto-approved, so the TTL is not extended (stays at the base {base}). {p} earlier block(s) in the last {d} days.",
    ttlAutoPending:
      "Block #{n} of this target, but the escalation was not applied (the proposal was treated as auto-approvable when it was made; it is now waiting for approval, with the base TTL of {base}).",
    ttlExplicit: "Block #{n} of this target. A person chose the TTL, so it is not extended ({base}).",
    ttlNotLonger:
      "Block #{n} of this target. The base TTL ({base}) is already longer than the step, so it is not extended.",
    impactTitle: "Impact estimate",
    impactWindow: "Seen by this server from this address (range) in the last {h} hours",
    impactSessionsLabel: "Other sessions",
    impactUaLabel: "Other user agents",
    impactUsersLabel: "Users who logged in successfully",
    impactLimit: "limit {n}",
    impactOver: "over",
    impactUnknown: "unknown",
    impactUnknownHint:
      "Not countable: no authentication event carries a user name and an outcome (this does not mean zero users).",
    impactOwnEvidence:
      "Sessions of this proposal's own evidence, and their user agents, are not counted as 'other'.",
    impactTruncated: "The scan hit its row limit, so the real numbers may be higher (lower bounds).",
    impactHigh:
      "Over the limit, so policy does not auto-approve this proposal. The address may be shared (public VPN, Tor exit, cloud NAT) and block unrelated users; that is a possibility, not a finding.",
    xffTitle: "Source taken from X-Forwarded-For",
    xffBody:
      "{n} of this proposal's evidence event(s) ({of} in total) took their source address from the X-Forwarded-For header. The sender can write that header freely, so it may be forged. Blocking an address that is not the real client would not stop the attacker and may block an unrelated address.",
    xffPeers: "Recorded as the TCP peer (gate.peer_ip label)",
    xffPeersHint:
      "This value is also read from a telemetry label and cannot be trusted where the sender can set labels.",
    nonGateTitle: "This path does not go through the Gate, so it is not blocked",
    nonGateBody:
      "In the last {h} hours this target also appeared in datasets that do not go through the Gate. This action only affects traffic that passes the Gate (snapshot at proposal time).",
    extTitle: "Expiry extensions",
    extBody: "New evidence arrived, so the expiry of this active action was pushed out.",
    extRow: "{at}: {from} → {to}",
    extRef: "ref",
    details: "Decision notes (TTL, impact estimate, cautions)",
  },
};

/** Short badges for the card header: only the cautions (XFF, high impact, a path outside the Gate) and escalation. */
export function ActionCautionBadges({ action }: { action: ResponseAction }) {
  const L = useLocal(strings);
  const i = readActionInsight(action);
  const escalated = i.ttl?.kind === "applied" ? i.ttl : null;
  if (!hasCaution(i) && !escalated) return null;
  return (
    <>
      {i.xff && (
        <Badge tone="warn" title={L.xffBadgeTitle}>
          <Network className="h-3 w-3" aria-hidden />
          {L.xffBadge}
        </Badge>
      )}
      {i.highImpact && (
        <Badge tone="warn" title={L.impactBadgeTitle}>
          <Users className="h-3 w-3" aria-hidden />
          {L.impactBadge}
        </Badge>
      )}
      {i.nonGateDatasets.length > 0 && (
        <Badge tone="warn" title={L.nonGateBadgeTitle}>
          <ShieldAlert className="h-3 w-3" aria-hidden />
          {L.nonGateBadge}
        </Badge>
      )}
      {escalated && (
        <Badge tone="neutral" title={L.ttlBadgeTitle}>
          <Timer className="h-3 w-3" aria-hidden />
          {fmt(L.ttlBadge, { n: escalated.nth })}
        </Badge>
      )}
    </>
  );
}

function TtlLine({ ttl, waiting }: { ttl: NonNullable<ActionInsight["ttl"]>; waiting: boolean }) {
  const L = useLocal(strings);
  const base = formatTtl(ttl.baseMinutes);
  const common = { n: ttl.nth, base, d: ttl.lookbackDays, p: ttl.nth - 1 };
  let text: string;
  switch (ttl.kind) {
    case "applied":
      text = ttl.stepMinutes
        ? fmt(L.ttlApplied, { ...common, ttl: formatTtl(ttl.ttlMinutes), step: formatTtl(ttl.stepMinutes) })
        : fmt(L.ttlAppliedNoStep, { ...common, ttl: formatTtl(ttl.ttlMinutes) });
      break;
    case "auto_approved":
      // Still waiting for a person (e.g. a blocker withheld the auto-approval): do not say it was auto-approved.
      text = fmt(waiting ? L.ttlAutoPending : L.ttlAuto, common);
      break;
    case "explicit_ttl":
      text = fmt(L.ttlExplicit, common);
      break;
    default:
      text = fmt(L.ttlNotLonger, common);
  }
  const strong = ttl.kind === "applied";
  return (
    <div className="flex items-start gap-2 text-xs">
      <Timer
        className={cn("mt-0.5 h-3.5 w-3.5 shrink-0", strong ? "text-accent" : "text-muted")}
        aria-hidden
      />
      <div>
        <div className="font-medium">{L.ttlTitle}</div>
        <p className={strong ? "text-fg/90" : "text-muted"}>{text}</p>
      </div>
    </div>
  );
}

function ImpactBlock({ impact, high }: { impact: NonNullable<ActionInsight["impact"]>; high: boolean }) {
  const L = useLocal(strings);
  const rows: { label: string; value: number | null; limit: number | null; over: boolean }[] = [
    {
      label: L.impactSessionsLabel,
      value: impact.otherSessions,
      limit: impact.limits.sessions,
      over: impact.exceeded.sessions,
    },
    {
      label: L.impactUaLabel,
      value: impact.otherUserAgents,
      limit: impact.limits.userAgents,
      over: impact.exceeded.userAgents,
    },
    {
      label: L.impactUsersLabel,
      value: impact.loginUsers,
      limit: impact.limits.loginUsers,
      over: impact.exceeded.loginUsers,
    },
  ];
  return (
    <div className="space-y-1.5 text-xs">
      <div className="flex items-start gap-2">
        <Users className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />
        <div>
          <div className="font-medium">{L.impactTitle}</div>
          <p className="text-muted">{fmt(L.impactWindow, { h: impact.windowHours })}</p>
        </div>
      </div>
      <dl className="ml-5 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-0.5">
        {rows.map((r) => (
          <div key={r.label} className="contents">
            <dt className="text-muted">{r.label}</dt>
            <dd className={cn("tabular-nums", r.over && "font-medium text-sev-medium")}>
              {r.value === null ? (
                <span className="inline-flex items-center gap-1 text-muted" title={L.impactUnknownHint}>
                  <CircleHelp className="h-3 w-3" aria-hidden />
                  {L.impactUnknown}
                </span>
              ) : (
                <>
                  {impact.truncated ? `${r.value}+` : r.value}
                  {r.limit !== null && (
                    <span className="ml-1.5 font-normal text-muted">
                      ({fmt(L.impactLimit, { n: r.limit })}
                      {r.over ? `: ${L.impactOver}` : ""})
                    </span>
                  )}
                </>
              )}
            </dd>
          </div>
        ))}
      </dl>
      <p className="ml-5 text-[11px] text-muted">{L.impactOwnEvidence}</p>
      {impact.loginUsers === null && <p className="ml-5 text-[11px] text-muted">{L.impactUnknownHint}</p>}
      {impact.truncated && <p className="ml-5 text-[11px] text-sev-medium">{L.impactTruncated}</p>}
      {high && (
        <Notice
          tone="warn"
          icon={<TriangleAlert className="h-4 w-4 text-sev-medium" aria-hidden />}
          className="ml-5"
        >
          {L.impactHigh}
        </Notice>
      )}
    </div>
  );
}

/**
 * The full set, for the approval dialog and for pending cards. Renders nothing when the action carries none of the
 * keys (older rows, non-network actions).
 */
export function ActionInsightPanel({ action, className }: { action: ResponseAction; className?: string }) {
  const L = useLocal(strings);
  const i = readActionInsight(action);
  if (!hasInsight(i)) return null;
  return (
    <div className={cn("space-y-2.5 rounded-md border border-line bg-surface-2/40 p-3", className)}>
      {i.ttl && <TtlLine ttl={i.ttl} waiting={action.status === "proposed"} />}
      {i.impact && <ImpactBlock impact={i.impact} high={i.highImpact} />}
      {i.xff && (
        <Notice
          tone="warn"
          icon={<Network className="h-4 w-4 text-sev-medium" aria-hidden />}
          title={L.xffTitle}
        >
          <p>{fmt(L.xffBody, { n: i.xff.events, of: i.xff.of_events })}</p>
          {i.xff.peer_ips.length > 0 && (
            <p className="mt-1">
              {L.xffPeers}:{" "}
              {i.xff.peer_ips.map((ip, k) => (
                <span key={`${ip}-${k}`}>
                  {k > 0 && ", "}
                  <Mono>
                    <SafeText text={ip} />
                  </Mono>
                </span>
              ))}
              <span className="block text-[11px]">{L.xffPeersHint}</span>
            </p>
          )}
        </Notice>
      )}
      {i.nonGateDatasets.length > 0 && (
        <Notice
          tone="warn"
          icon={<ShieldAlert className="h-4 w-4 text-sev-medium" aria-hidden />}
          title={L.nonGateTitle}
        >
          <p>{fmt(L.nonGateBody, { h: i.gate?.window_hours ?? 0 })}</p>
          <p className="mt-1">
            {i.nonGateDatasets.map((d, k) => (
              <span key={d}>
                {k > 0 && ", "}
                <Mono>
                  <SafeText text={d} />
                </Mono>
              </span>
            ))}
          </p>
        </Notice>
      )}
      {i.extensions.length > 0 && (
        <div className="space-y-1 text-xs">
          <div className="flex items-start gap-2">
            <Timer className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" aria-hidden />
            <div>
              <div className="font-medium">{L.extTitle}</div>
              <p className="text-muted">{L.extBody}</p>
            </div>
          </div>
          <ul className="ml-5 space-y-0.5 text-muted">
            {i.extensions.map((x) => (
              <li key={`${x.at}-${x.to}`} className="tabular-nums">
                {fmt(L.extRow, {
                  at: formatDateTime(x.at),
                  from: formatDateTime(x.from),
                  to: formatDateTime(x.to),
                })}
                {x.ref && (
                  <span className="ml-1.5">
                    ({L.extRef}: <Mono>{x.ref.slice(0, 8)}</Mono>)
                  </span>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

/** Same content collapsed, for cards that are no longer waiting for a decision (active / history). */
export function ActionInsightDetails({ action }: { action: ResponseAction }) {
  const L = useLocal(strings);
  if (!hasInsight(readActionInsight(action))) return null;
  return (
    <details className="mt-2 text-xs">
      <summary className="cursor-pointer text-muted hover:text-fg">{L.details}</summary>
      <ActionInsightPanel action={action} className="mt-1" />
    </details>
  );
}
