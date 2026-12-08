"""Gate policy path: the Gate says its policy was refused, rolled back, wiped, or missing for a while (audit #139 / #190).

The policy decides what the protected site serves. A Gate reports, as a ``gate.health`` event with
``health.policy_event`` set (:mod:`tokiwa.gate.policy`):

* ``rejected``   - a policy failed the signature check (wrong pin, rotated key, old server, or someone on the path);
* ``rollback``   - ``generated_at`` went backwards (a replayed older answer, or the server's clock stepped back);
* ``purge``      - blocked entries or all decoys disappeared in one step (a wiped policy, or a bulk revert / config change);
* ``content_rejected`` - part of a policy was outside the Gate's HTML / decoy allowlist, so the canary or decoys are missing;
* ``outage``     - the Gate ran without a server-confirmed policy for a while (none at all, the saved one, or the last
  one it had fetched), and the server answers again;
* ``derive_key_missing`` / ``derive_key_mismatch`` / ``derive_unsupported`` - the server leaves the honeytoken values to
  the Gate (``deception.gate_derive_key``, audit #233) and this Gate cannot derive them (no key, another key, an older
  Gate): the decoys and the AI canary are not served, so no trap can trip.

No source IP is attached on purpose: the alert is about a sensor, and nothing should be proposed against an address.
The labels are written by the sender, so an event sent with a token that lacks the gate scope (``ingest.trust=low``) is
ignored, as in ``web.masked_payload``: an ingest-only token must not be able to raise "policy refused" alerts.
The severities are a judgement: a refused or rolled-back policy can be an attack on the path (or a misconfiguration
that has the same effect), so they are high; a purge or an outage with no policy at all is medium; the rest is low.
"""

from __future__ import annotations

from tokiwa.detect.base import Detector, register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.schemas.alerts import AlertCategory, AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event, EventKind
from tokiwa.util import short_hash

# tokiwa.api.routes.ingest.LABEL_TRUST / TRUST_LOW (not imported: detectors do not depend on the API layer).
TRUST_LABEL = "ingest.trust"
TRUST_LOW = "low"

_KINDS = {
    "rejected": ("refused a policy from the server", Severity.HIGH),
    "rollback": ("received an older policy than it already had", Severity.HIGH),
    "purge": ("received a policy with most blocks or all decoys gone", Severity.MEDIUM),
    "content_rejected": ("refused part of a policy (HTML / decoy allowlist)", Severity.LOW),
    "outage": ("ran without a server-confirmed policy", Severity.LOW),
    "derive_key_mismatch": ("derives honeytoken values with another key than the server", Severity.MEDIUM),
    "derive_key_missing": ("has no usable key for the honeytoken values of its policy", Severity.MEDIUM),
    "derive_unsupported": ("cannot resolve the honeytoken placeholders of its policy", Severity.MEDIUM),
}
_ADVICE = {
    "rejected": (
        "Check gate.policy_public_key against `tokiwa gate policy-key` on the server (a rotated or restored key "
        "needs the new public key on every Gate) and who can answer the Gate's policy requests (plain http://, a "
        "TLS-intercepting proxy, DNS). The Gate keeps enforcing its last good policy meanwhile."
    ),
    "rollback": (
        "A replayed older response (the signature of an old policy is still valid) or a server clock that stepped "
        "back. Compare the server's clock and the Gate's /__tokiwa/health policy.last_rejection."
    ),
    "purge": (
        "Check the response actions that expired or were reverted at that time and the deception settings. If "
        "nothing changed on the server, treat the policy path as tampered with (pin the server key)."
    ),
    "content_rejected": (
        "The server generated HTML or a decoy the Gate will not serve (e.g. a custom content_template with a "
        "script or style element). See docs/gate.md, the allowlist section."
    ),
    "derive_key_mismatch": (
        "deception.gate_derive_key differs between the server and this Gate (compare `tokiwa gate derive-key "
        "--fingerprint` on both, and `key_fingerprint` of /api/v1/health). The Gate serves no decoys or AI canary "
        "meanwhile; values it served with another key would never trip a detector."
    ),
    "derive_key_missing": (
        "The server leaves honeytoken values to the Gate (deception.gate_derive_key is set there) but this Gate has no "
        "usable key. Set the same deception.gate_derive_key on the Gate (environment or *_FILE secret). It serves no "
        "decoys or AI canary meanwhile."
    ),
    "derive_unsupported": (
        "The policy holds honeytoken placeholders this Gate cannot resolve (a Gate older than the server, or a newer "
        "derivation version). Update the Gate. It serves no decoys or AI canary meanwhile."
    ),
    "outage": (
        "Blocks approved in that window were not enforced by this Gate. Check the Gate -> server path "
        "(health.policy_outage_cause) and whether the server was down."
    ),
}


def _int(value: str | None) -> int:
    try:
        return max(0, int(value or 0))
    except ValueError:
        return 0


@register_detector
class GatePolicyHealthDetector(Detector):
    id = "sensor.gate_policy_health"
    name = "Gate policy refused / rolled back / missing"
    description = (
        "TOKIWA Gate reports that its policy was refused (signature), rolled back, wiped, partly outside the "
        "HTML allowlist, or missing for a while (audit #139, #190)."
    )
    category = AlertCategory.ANOMALY
    kinds = frozenset({EventKind.CUSTOM})
    default_severity = Severity.MEDIUM

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        if event.dataset != "gate.health":
            return []
        if event.labels.get(TRUST_LABEL) == TRUST_LOW:
            return []  # sent with a token that lacks the gate scope: the label could be forged
        kind = event.labels.get("health.policy_event", "")
        if kind not in _KINDS:
            return []
        what, severity = _KINDS[kind]
        if kind == "outage" and _int(event.labels.get("health.policy_none_seconds")) >= 60:
            severity = Severity.MEDIUM  # the Gate enforced nothing at all for a minute or more
        sensor = (event.sensor_id or "unknown")[:128]
        return [
            self.draft(
                event,
                title=f"Gate {sensor} {what}",
                description=f"{event.message or ''} {_ADVICE[kind]}".strip(),
                severity=severity,
                confidence=0.6,
                entities={"sensor": sensor},
                tags=["sensor", "gate-policy", kind],
                fingerprint=f"{self.id}|{short_hash(sensor, 32)}|{kind}",
                details={k: v for k, v in event.labels.items() if k.startswith("health.")},
            )
        ]
