"""Channel-independent notification content (ja / en templates).

Alert titles and descriptions can contain attacker-controlled fragments (paths, user agents). They are
shown to humans only, but we still strip control / bidi / zero-width characters, cap lengths, and let each
channel neutralize its own markup (Slack, Discord Markdown, links) in :mod:`tokiwa.notify.channels`.

Audit #128 / #168: free text written by the LLM (incident summary, proposal ``reason``) is left out unless
``notify.include_summary`` (it is steerable through the telemetry and may quote personal data from the
evidence into a third-party chat service); ``notify.include_source_ip=false`` hides IP addresses (source IPs and
IP / CIDR action targets). Approval requests then carry only structured fields and the UI link.

Issue #229 (from audit #62): when that text is included, it is labelled as unverified ("AI 要約（未検証）" when the
triage record shows an LLM answered) and its URLs are removed for every channel, the webhook included. A summary
has no reason to link anywhere; TOKIWA's own link is :attr:`Notification.url`.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Literal

from pydantic import BaseModel, Field

from tokiwa.config import NotifySettings, get_settings
from tokiwa.schemas.alerts import Alert, Incident
from tokiwa.schemas.common import Severity
from tokiwa.schemas.response import ActionProposer, ActionStatus, ResponseAction

NotificationKind = Literal["alert", "incident", "action", "test", "digest", "config"]

# Rule id prefix of the self-monitoring alerts (``tokiwa.selfmon.checks``). Detectors on telemetry use their own
# prefixes and Sigma rules are ``sigma:<id>``, so a sender cannot produce one.
SYSTEM_RULE_PREFIX = "system."

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
# Bidi overrides / isolates and zero-width characters: they can make a target or a link read differently from
# what it is (e.g. reversed text in an approval request).
_INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿]")
HIDDEN = "(hidden)"


class Notification(BaseModel):
    kind: NotificationKind
    title: str
    text: str
    severity: Severity
    url: str | None = None
    # Same key within ``notify.dedup_minutes`` is suppressed unless the severity went up. None = never.
    dedup_key: str | None = None
    fields: dict[str, str] = Field(default_factory=dict)
    # Machine-readable payload for generic webhooks (ids, scores ...).
    data: dict[str, Any] = Field(default_factory=dict)
    # Issue #199: a channel that does not accept it (429 / timeout / 5xx ...) leaves it in the notification outbox to
    # be retried. Only for messages a person has to act on (approval requests), not for alert / incident traffic.
    reliable: bool = False
    # A self-monitoring alert (``system.*`` without a source IP, #79): with ``notify.system_alerts_ignore_min_severity``
    # it reaches every channel whatever the channel's minimum severity.
    system: bool = False


def clean(value: object, limit: int = 300) -> str:
    """Single-line-safe display text: no control chars (keeps \\n) or invisible ones, length-capped."""
    s = _INVISIBLE.sub("", _CONTROL.sub(" ", str(value)))
    return s if len(s) <= limit else s[: limit - 1] + "…"


# scheme://... (also an already defanged hxxps://) and www.-addresses, up to the first character that cannot be in a
# URL (RFC 3986), so the label of a Slack <url|label> / Markdown [label](url) and Japanese text right after it stay.
# ASCII lookbehind, not \b: Python counts Japanese letters as word characters ("詳細はhttps://...").
_URL = re.compile(
    r"(?i)(?:(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*://|(?<![a-z0-9.-])www\.)[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]*"
)
URL_REMOVED = "[URL removed]"


def free_text(value: object, limit: int) -> str:
    """Free text written by the LLM (or a rule from untrusted input) for a notification: no URLs, then :func:`clean`."""
    return clean(_URL.sub(URL_REMOVED, str(value)), limit)


def _summary_labels(incident: Incident) -> tuple[str, str]:
    """``AI 要約（未検証）`` when an LLM wrote the triage verdict, else a neutral "unverified" label (rule fallback).

    Records stored before ``provider`` existed count as LLM-written unless their tier is ``rules`` (the cautious
    reading: the label then claims less trust, never more).
    """
    record = incident.triage
    if record is not None and (
        (record.provider is not None and record.provider != "mock")
        or (record.provider is None and record.tier != "rules")
    ):
        return "AI 要約（未検証）", "AI summary (unverified)"
    return "自動生成の要約（未検証）", "Generated summary (unverified)"


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return False
    return True


def _ip(value: str | None, settings: NotifySettings) -> str | None:
    """An IP shown in a notification, or :data:`HIDDEN` when ``notify.include_source_ip`` is off."""
    if value is None:
        return None
    return value if settings.include_source_ip else HIDDEN


def _target(value: str, settings: NotifySettings) -> str:
    """Action targets are hidden like source IPs when they are IP / CIDR (paths and names stay)."""
    return HIDDEN if not settings.include_source_ip and _is_ip(value) else value


def ui_link(path: str, settings: NotifySettings | None = None) -> str | None:
    s = settings or get_settings().notify
    if not s.public_ui_url:
        return None
    return s.public_ui_url.rstrip("/") + path


def _pick(ja: str, en: str, settings: NotifySettings, *, sep: str) -> str:
    if settings.language == "ja":
        return ja
    if settings.language == "en":
        return en
    return f"{ja}{sep}{en}"


def _title(ja: str, en: str, settings: NotifySettings) -> str:
    return _pick(ja, en, settings, sep=" / ")


def _body(ja: str, en: str, settings: NotifySettings) -> str:
    return _pick(ja, en, settings, sep="\n\n")


def render_alert(alert: Alert, settings: NotifySettings | None = None) -> Notification:
    s = settings or get_settings().notify
    title = clean(alert.title, 200)
    src = _ip(alert.source_ip, s) or "-"
    ai = f"{alert.ai_score:.2f}" if alert.ai_score is not None else "-"
    desc = clean(alert.description, 600)
    ja = f"新しいアラート（{alert.severity.value}）: {title}\n送信元: {src} / カテゴリ: {alert.category.value} / AI スコア: {ai}"
    en = f"New alert ({alert.severity.value}): {title}\nSource: {src} / Category: {alert.category.value} / AI score: {ai}"
    if desc:
        ja += f"\n{desc}"
        en += f"\n{desc}"
    return Notification(
        kind="alert",
        title=_title(f"[TOKIWA] アラート: {title}", f"[TOKIWA] Alert: {title}", s),
        text=_body(ja, en, s),
        severity=alert.severity,
        url=ui_link(f"/alerts/{alert.id}", s),
        # Audit #117: the campaign (ADR-0008 C) when there is one, so rotating addresses does not reset the window.
        dedup_key=(
            f"alert:campaign:{alert.entities['campaign']}"
            if (alert.entities or {}).get("campaign")
            else f"alert:{alert.source_ip}"
            if alert.source_ip
            else f"alert-fp:{alert.fingerprint}"
        ),
        fields={
            "severity": alert.severity.value,
            "source_ip": src,
            "category": alert.category.value,
            "rule": clean(alert.rule_id, 120),
            "ai_score": ai,
        },
        data={
            "alert_id": alert.id,
            "rule_id": alert.rule_id,
            "source_ip": alert.source_ip if s.include_source_ip else None,
            "severity": alert.severity.value,
            "category": alert.category.value,
            "ai_score": alert.ai_score,
            "incident_id": alert.incident_id,
        },
        system=alert.rule_id.startswith(SYSTEM_RULE_PREFIX) and alert.source_ip is None,
    )


def render_incident(
    incident: Incident,
    *,
    previous: Severity | None = None,
    settings: NotifySettings | None = None,
) -> Notification:
    s = settings or get_settings().notify
    title = clean(incident.title, 200)
    ips = (
        (", ".join(incident.source_ips[:5]) if s.include_source_ip else HIDDEN)
        if incident.source_ips
        else "-"
    )
    ai = f"{incident.ai_score:.2f}" if incident.ai_score is not None else "-"
    if previous is None:
        head_ja, head_en = "新しいインシデント", "New incident"
    else:
        head_ja = f"インシデントの重大度が上昇（{previous.value} → {incident.severity.value}）"
        head_en = f"Incident severity raised ({previous.value} -> {incident.severity.value})"
    summary = free_text(incident.summary, 600) if s.include_summary else ""
    ja = (
        f"{head_ja}: {title}\n送信元: {ips} / アクター: {incident.actor_type.value} / AI スコア: {ai}"
        f" / アラート数: {incident.alert_count}"
    )
    en = (
        f"{head_en}: {title}\nSources: {ips} / Actor: {incident.actor_type.value} / AI score: {ai}"
        f" / Alerts: {incident.alert_count}"
    )
    if summary:
        label_ja, label_en = _summary_labels(incident)
        ja += f"\n{label_ja}: {summary}"
        en += f"\n{label_en}: {summary}"
    return Notification(
        kind="incident",
        title=_title(f"[TOKIWA] インシデント: {title}", f"[TOKIWA] Incident: {title}", s),
        text=_body(ja, en, s),
        severity=incident.severity,
        url=ui_link(f"/incidents/{incident.id}", s),
        dedup_key=f"incident:{incident.id}",
        fields={
            "severity": incident.severity.value,
            "actor_type": incident.actor_type.value,
            "source_ips": clean(ips, 200),
            "alerts": str(incident.alert_count),
            "kill_chain": clean(" > ".join(incident.kill_chain), 200) or "-",
        },
        data={
            "incident_id": incident.id,
            "severity": incident.severity.value,
            "previous_severity": previous.value if previous else None,
            "actor_type": incident.actor_type.value,
            "ai_score": incident.ai_score,
            "source_ips": incident.source_ips[:20] if s.include_source_ip else [],
        },
    )


# Approval requests are treated as "high" so they reach channels with the default threshold.
ACTION_SEVERITY = Severity.HIGH


def render_action(
    action: ResponseAction, *, pending: bool = True, settings: NotifySettings | None = None
) -> Notification:
    """Approval request (pending) or an informational notice when policy auto-approved it."""
    s = settings or get_settings().notify
    t = action.action_type.value
    target = clean(_target(action.target, s), 120)
    ttl = f"{action.ttl_minutes} min" if action.ttl_minutes else "-"
    # The reason is usually LLM-written (steerable through telemetry): only with notify.include_summary.
    reason = free_text(action.reason, 500) if s.include_summary else ""
    if pending:
        ja = f"対処の承認依頼: {t} → {target}（TTL {ttl}, 提案元 {action.proposed_by.value}）\n承認するまで実行されません。"
        en = f"Approval required: {t} -> {target} (TTL {ttl}, proposed by {action.proposed_by.value})\nNothing runs until a human approves."
        title = _title(f"[TOKIWA] 承認依頼: {t} {target}", f"[TOKIWA] Approval required: {t} {target}", s)
    else:
        ja = f"ポリシーにより自動承認された対処: {t} → {target}（TTL {ttl}, 状態 {action.status.value}）"
        en = f"Action auto-approved by policy: {t} -> {target} (TTL {ttl}, status {action.status.value})"
        title = _title(f"[TOKIWA] 自動承認: {t} {target}", f"[TOKIWA] Auto-approved: {t} {target}", s)
    if reason:
        by_llm = action.proposed_by == ActionProposer.LLM
        ja += f"\n{'理由（AI・未検証）' if by_llm else '理由'}: {reason}"
        en += f"\n{'Reason (AI, unverified)' if by_llm else 'Reason'}: {reason}"
    return Notification(
        kind="action",
        title=title,
        text=_body(ja, en, s),
        severity=ACTION_SEVERITY,
        url=ui_link(f"/response?action={action.id}", s),
        dedup_key=f"action:{t}:{action.target}",
        reliable=pending,
        fields={
            "action": t,
            "target": target,
            "ttl": ttl,
            "status": action.status.value,
            "proposed_by": action.proposed_by.value,
        },
        data={
            "action_id": action.id,
            "action_type": t,
            "target": _target(action.target, s),
            "status": action.status.value,
            "ttl_minutes": action.ttl_minutes,
            "incident_id": action.incident_id,
            "alert_id": action.alert_id,
        },
    )


_GROUP_TARGETS_SHOWN = 10
_GROUP_IDS_IN_DATA = 50


def render_action_group(
    actions: list[ResponseAction],
    *,
    scope: Literal["campaign", "incident"],
    scope_id: str,
    settings: NotifySettings | None = None,
) -> Notification:
    """One message for several approval requests of the same campaign / incident (issue #188).

    Built from validated fields only (action type, target, id): no reason / LLM text. Each proposal is still its own
    row in the UI, so the message only says how many there are and lists some targets. IP / CIDR targets are hidden
    like everywhere else when ``notify.include_source_ip`` is off.
    """
    s = settings or get_settings().notify
    n = len(actions)
    shown_actions = actions[:_GROUP_TARGETS_SHOWN]
    shown = ", ".join(f"{a.action_type.value} {clean(_target(a.target, s), 80)}" for a in shown_actions)
    more = n - len(shown_actions)
    tail_ja = f" ほか {more} 件" if more > 0 else ""
    tail_en = f" and {more} more" if more > 0 else ""
    scope_ja = "キャンペーン" if scope == "campaign" else "インシデント"
    ja = (
        f"同じ{scope_ja}で新たに {n} 件の承認依頼があります（対象の一部: {shown}{tail_ja}）。\n"
        "承認するまで実行されません。1 件ずつ画面で確認・承認してください。"
    )
    en = (
        f"{n} more approval requests for the same {scope} (some targets: {shown}{tail_en}).\n"
        "Nothing runs until a human approves; review each one in the UI."
    )
    return Notification(
        kind="action",
        title=_title(
            f"[TOKIWA] 承認依頼 {n} 件（同じ{scope_ja}）",
            f"[TOKIWA] {n} approval requests (same {scope})",
            s,
        ),
        text=_body(ja, en, s),
        severity=ACTION_SEVERITY,
        url=ui_link("/response", s),
        dedup_key=None,  # the grouping window already limits how often this goes out
        fields={"count": str(n), "scope": scope, "targets": clean(shown, 300)},
        data={
            "action_ids": [a.id for a in actions[:_GROUP_IDS_IN_DATA]],
            "count": n,
            "group": {"scope": scope, "id": scope_id},
            "status": ActionStatus.PROPOSED.value,
        },
        reliable=True,
    )


def render_action_notice(
    *,
    action_id: str,
    target: str,
    incident_id: str | None,
    alert_id: str | None,
    settings: NotifySettings | None = None,
) -> Notification:
    """Body of an approved ``notify`` response action. Built from validated fields only (no free text)."""
    s = settings or get_settings().notify
    tgt = clean(_target(target, s), 120)
    link = (
        ui_link(f"/incidents/{incident_id}", s)
        if incident_id
        else ui_link(f"/response?action={action_id}", s)
    )
    ja = f"対応要請: {tgt} について確認してください（承認済みの通知アクション）。"
    en = f"Attention requested: please review {tgt} (approved notify action)."
    return Notification(
        kind="action",
        title=_title(f"[TOKIWA] 対応要請: {tgt}", f"[TOKIWA] Attention: {tgt}", s),
        text=_body(ja, en, s),
        severity=Severity.HIGH,
        url=link,
        dedup_key=None,
        fields={"target": tgt, "incident": incident_id or "-", "alert": alert_id or "-"},
        data={
            "action_id": action_id,
            "target": _target(target, s),
            "incident_id": incident_id,
            "alert_id": alert_id,
        },
    )


def render_digest(count: int, titles: list[str], settings: NotifySettings | None = None) -> Notification:
    """Summary of the notifications a channel's rate limit held back (audit #117)."""
    s = settings or get_settings().notify
    shown = "\n".join(f"- {clean(t, 160)}" for t in titles[:10])
    more = count - min(len(titles), 10)
    tail_ja = f"\nほか {more} 件" if more > 0 else ""
    tail_en = f"\n...and {more} more" if more > 0 else ""
    return Notification(
        kind="digest",
        title=_title(
            f"[TOKIWA] 通知 {count} 件をまとめました", f"[TOKIWA] {count} notifications summarised", s
        ),
        text=_body(
            f"送信上限（notify.max_per_minute）を超えた通知をまとめています。詳細は画面で確認してください。\n{shown}{tail_ja}",
            f"Notifications over notify.max_per_minute were held back; see the UI for details.\n{shown}{tail_en}",
            s,
        ),
        severity=Severity.HIGH,
        url=ui_link("/alerts", s),
        dedup_key=None,
        fields={"held_back": str(count)},
        data={"held_back": count},
    )


def render_test(settings: NotifySettings | None = None) -> Notification:
    s = settings or get_settings().notify
    return Notification(
        kind="test",
        title=_title("[TOKIWA] テスト通知", "[TOKIWA] Test notification", s),
        text=_body("これは TOKIWA からのテスト通知です。", "This is a test notification from TOKIWA.", s),
        severity=Severity.INFO,
        url=ui_link("/", s),
        dedup_key=None,
    )


# Issue #228: who changed which LLM setting. Values are never shown: secrets arrive as "set" / "cleared" (the audit
# summary of ``PUT /llm/config``), URLs are already masked there, and everything else is cut to a short, cleaned text.
_CONFIG_CHANGE_FIELDS_SHOWN = 12


def render_llm_config_change(
    *, actor: str, action: str, changes: dict[str, Any], settings: NotifySettings | None = None
) -> Notification:
    """High-priority notice that the LLM settings were changed from the UI (``llm.config.update`` / ``.reset``)."""
    s = settings or get_settings().notify
    who = clean(actor, 80) or "?"
    names = sorted(str(k) for k in changes)
    shown = [f"{clean(k, 60)}: {clean(changes[k], 80)}" for k in names[:_CONFIG_CHANGE_FIELDS_SHOWN]]
    more = len(names) - len(shown)
    detail = "\n".join(f"- {line}" for line in shown) or "-"
    if more > 0:
        detail += f"\n...(+{more})"
    reset = action == "reset"
    head_ja = (
        "LLM 設定が初期化されました（画面からの上書きを全削除）" if reset else "LLM 設定が変更されました"
    )
    head_en = "LLM settings were reset (all UI overrides removed)" if reset else "LLM settings were changed"
    ja = f"{head_ja}: 実行者 {who}\n{detail}\n心当たりがなければ、そのアカウントのセッションを失効させ、API キーを再発行してください。"
    en = f"{head_en}: by {who}\n{detail}\nIf this was not you, revoke that account's sessions and rotate the API key."
    return Notification(
        kind="config",
        title=_title(f"[TOKIWA] LLM 設定の変更（{who}）", f"[TOKIWA] LLM settings changed ({who})", s),
        text=_body(ja, en, s),
        severity=Severity.HIGH,
        url=ui_link("/llm", s),
        dedup_key=None,  # every change is reported: it is rare, and a second change may be the attacker's
        fields={"actor": who, "action": action, "changed": clean(", ".join(names), 300) or "-"},
        data={"actor": who, "action": action, "fields": names},
        reliable=True,
    )
