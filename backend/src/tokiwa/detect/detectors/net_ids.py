"""``net.ids_alert``: Suricata alerts and Zeek notices become TOKIWA alerts.

Severity mapping (tunable in the tables below):

* Suricata ``alert.severity`` 1 -> high, 2 -> medium, 3 -> low, other/unknown -> low (1 is the most severe
  in Suricata's classification.config convention).
* Zeek notices by ``note`` prefix (``_ZEEK_NOTES``); unknown notices -> medium.

``rule_id`` is ``<engine>:<signature id or note>`` so dashboards can rank individual signatures, while the
detector itself can still be toggled as one unit (``net.ids_alert``).

Entities (issue #217): ``attacker_ip`` / ``victim_ip`` name the two sides explicitly, so a response proposal never has
to guess from ``source_ip`` / ``dest_ip`` which one is ours. Suricata alerts are attributed by the sensor
(``sensors/suricata.py``, audit #123: ``Event.source`` is already the attacking side, ``to_client`` swapped), so both
are always set. A Zeek notice is different: ``src`` is only the attacker for the notices that say so (``_ZEEK_NOTES``,
last column). For the others (software inventory, packet loss, invalid certificate of a server *we* contacted, ...)
neither entity is set, and a consumer must treat "no ``attacker_ip``" as "nobody to act against". ``source_ip`` /
``dest_ip`` / ``dest_port`` stay as they were (the raw sides of the record).
"""

from __future__ import annotations

from tokiwa.detect.base import Detector, register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.schemas.alerts import AlertCategory, AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event, EventKind, IdsInfo
from tokiwa.util import short_hash

_SURICATA_SEVERITY = {1: Severity.HIGH, 2: Severity.MEDIUM, 3: Severity.LOW}

# note prefix -> (severity, category, mitre, src_is_attacker)
# ``src_is_attacker`` (issue #217): the notice's ``src`` is the offending side. TODO(verify): this follows Zeek's
# policy scripts as remembered (Scan::*, SSH::Password_Guessing, FTP::Bruteforcing and HTTP::SQL_Injection_Attacker
# set ``$src`` to the originator doing it) and was not checked against a Zeek source tree here. The *_Victim variant
# of the SQL injection notice is excluded on purpose (its ``src`` is probably the attacked server). When unsure the
# flag is False: a missing ``attacker_ip`` costs a proposal, a wrong one blocks an innocent address.
_ZEEK_NOTES: list[tuple[str, Severity, AlertCategory, tuple[str, ...], bool]] = [
    ("Scan::", Severity.MEDIUM, AlertCategory.SCAN, ("T1046",), True),
    ("SSH::Password_Guessing", Severity.HIGH, AlertCategory.CREDENTIAL_ATTACK, ("T1110",), True),
    ("FTP::Bruteforcing", Severity.HIGH, AlertCategory.CREDENTIAL_ATTACK, ("T1110",), True),
    ("HTTP::SQL_Injection_Victim", Severity.HIGH, AlertCategory.EXPLOIT_ATTEMPT, ("T1190",), False),
    ("HTTP::SQL_Injection", Severity.HIGH, AlertCategory.EXPLOIT_ATTEMPT, ("T1190",), True),
    ("SSL::Invalid_Server_Cert", Severity.LOW, AlertCategory.IDS, (), False),
    ("Weird::", Severity.LOW, AlertCategory.ANOMALY, (), False),
    ("CaptureLoss::", Severity.INFO, AlertCategory.OTHER, (), False),
    ("PacketFilter::", Severity.INFO, AlertCategory.OTHER, (), False),
    ("Software::", Severity.INFO, AlertCategory.OTHER, (), False),
]

# Suricata classtype text (alert.category) hints -> category
_SURICATA_CATEGORY_HINTS: list[tuple[str, AlertCategory]] = [
    ("scan", AlertCategory.SCAN),
    ("web application attack", AlertCategory.EXPLOIT_ATTEMPT),
    ("exploit", AlertCategory.EXPLOIT_ATTEMPT),
    ("privilege gain", AlertCategory.EXPLOIT_ATTEMPT),
    ("credential", AlertCategory.CREDENTIAL_ATTACK),
    ("brute", AlertCategory.CREDENTIAL_ATTACK),
]


def _fp(*parts: object) -> str:
    """Dedup key that fits ``alerts.fingerprint`` (String(128)) even for long host names."""
    key = "|".join(str(p) for p in parts)
    return key if len(key) <= 128 else f"{parts[0]}|{short_hash(key, 32)}"


def source_is_attacker(ids: IdsInfo) -> bool:
    """Whether ``Event.source`` of this IDS event is the attacking side (see the module docstring)."""
    if (ids.engine or "").lower() != "zeek":
        return True  # Suricata: attributed by the sensor (audit #123)
    note = ids.signature or ""
    for prefix, _, _, _, attacker in _ZEEK_NOTES:
        if note.startswith(prefix):
            return attacker
    return False  # an unknown notice: nobody to act against


def classify(ids: IdsInfo) -> tuple[Severity, AlertCategory, tuple[str, ...]]:
    engine = (ids.engine or "").lower()
    if engine == "zeek":
        note = ids.signature or ""
        for prefix, sev, cat, mitre, _ in _ZEEK_NOTES:
            if note.startswith(prefix):
                return sev, cat, mitre
        return Severity.MEDIUM, AlertCategory.IDS, ()
    sev = _SURICATA_SEVERITY.get(ids.severity or 0, Severity.LOW if ids.severity else Severity.MEDIUM)
    text = (ids.category or "").lower()
    for hint, cat in _SURICATA_CATEGORY_HINTS:
        if hint in text:
            return sev, cat, ()
    return sev, AlertCategory.IDS, ()


@register_detector
class IdsAlertDetector(Detector):
    id = "net.ids_alert"
    name = "IDS signature alert"
    description = "Suricata alert / Zeek notice forwarded as a TOKIWA alert with a severity mapping."
    category = AlertCategory.IDS
    kinds = frozenset({EventKind.IDS_ALERT})
    default_severity = Severity.MEDIUM

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        ids = event.ids
        if ids is None or not (ids.signature or ids.signature_id):
            return []
        engine = (ids.engine or "ids").lower()
        severity, category, mitre = classify(ids)
        ref = str(ids.signature_id) if ids.signature_id is not None else (ids.signature or "?")
        signature = ids.signature or f"signature {ref}"
        src = event.source_ip
        tags = ["ids", engine]
        if ids.action and ids.action.lower() in {"blocked", "drop", "dropped", "reject"}:
            tags.append("blocked")
        entities: dict[str, str] = {"signature": signature[:200]}
        if src:
            entities["source_ip"] = src
        if event.destination and event.destination.ip:
            entities["dest_ip"] = event.destination.ip
        if event.destination and event.destination.port is not None:
            entities["dest_port"] = str(event.destination.port)
        if source_is_attacker(ids):
            if src:
                entities["attacker_ip"] = src
            if event.destination and event.destination.ip:
                entities["victim_ip"] = event.destination.ip
        return [
            self.draft(
                event,
                title=f"{engine}: {signature}"[:300],
                description=(event.message or signature)[:2000],
                severity=severity,
                confidence=0.8,
                category=category,
                mitre=list(mitre),
                rule_id=f"{engine}:{ref}"[:128],
                entities=entities,
                tags=tags,
                fingerprint=_fp(self.id, engine, ref, src or "-"),
                details={
                    "engine": engine,
                    "signature": signature,
                    "signature_id": ids.signature_id,
                    "ids_category": ids.category,
                    "ids_severity": ids.severity,
                    "action": ids.action,
                },
            )
        ]
