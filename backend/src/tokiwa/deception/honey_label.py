"""The label with which the Gate says "a honey value was in the raw request" (audit #29, ADR-0010 S2).

Redaction hides the values of ``Authorization`` / ``Cookie`` / ``X-API-Key`` and of ``token=`` / ``api_key=`` parameters,
so ``deception.trip`` (which reads the redacted event) never saw a decoy value used the natural way. The Gate, which holds
the values of the policy it serves, searches the raw request and ships only *which* asset's *which* slot was found
*where*: ``<asset id>:<slot>@<where>``, ``where`` = ``header:<name>`` | ``query`` | ``query:<param>`` | ``body``.
The value never travels. One definition for both sides, so the format cannot drift.

Trust is the same as for ``gate.hidden_signals``: written by the sender, so the server counts it only from a ``gate.*``
event that was not marked ``ingest.trust=low`` (an ingest-only token could otherwise forge trips).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

HONEY_LABEL = "gate.honey_refs"
# tokiwa.api.routes.ingest.LABEL_TRUST / TRUST_LOW (not imported: no dependency on the API layer; a test pins the values).
TRUST_LABEL = "ingest.trust"
TRUST_LOW = "low"
MAX_HITS = 12  # per event
MAX_LABEL_CHARS = 512
MAX_NAME_CHARS = 48

_NAME_CHARS = re.compile(r"[^A-Za-z0-9_.\-]")
_ENTRY = re.compile(
    r"^(?P<asset>[0-9A-Za-z_]{1,64}):(?P<slot>[a-z_]{1,32})@(?P<where>header:[A-Za-z0-9_.\-]{1,48}|query(?::[A-Za-z0-9_.\-]{1,48})?|body)$"
)


@dataclass(frozen=True, slots=True)
class HoneyHit:
    asset_id: str
    slot: str
    where: str  # "header:<name>" | "query" | "query:<param>" | "body"

    def entry(self) -> str:
        return f"{self.asset_id}:{self.slot}@{self.where}"


def safe_name(name: str) -> str:
    """A header / parameter name as it may appear in the label: a restricted charset, at most 48 characters."""
    return _NAME_CHARS.sub("_", name)[:MAX_NAME_CHARS] or "_"


def format_label(hits: list[HoneyHit]) -> str:
    out: list[str] = []
    size = 0
    for h in dict.fromkeys(hits):
        e = h.entry()
        if len(out) >= MAX_HITS or size + len(e) + 1 > MAX_LABEL_CHARS:
            break
        out.append(e)
        size += len(e) + 1
    return ",".join(out)


def parse_label(value: str | None) -> list[HoneyHit]:
    """Entries of a label; anything malformed is dropped (the label is attacker-reachable input)."""
    if not value:
        return []
    hits: list[HoneyHit] = []
    for part in value[: MAX_LABEL_CHARS * 2].split(","):
        m = _ENTRY.match(part.strip())
        if m is not None and len(hits) < MAX_HITS:
            hits.append(HoneyHit(m["asset"], m["slot"], m["where"]))
    return hits


def trusted_hits(dataset: str, labels: Mapping[str, str]) -> list[HoneyHit]:
    """The label's entries when the event may carry it: a ``gate.*`` dataset sent with a token that has the gate scope.

    An event of a Gate dataset from a token *without* that scope is marked ``ingest.trust=low`` at ingest; its label
    could be forged, so it counts for nothing (the same rule as ``web.masked_payload``).
    """
    if not dataset.startswith("gate.") or labels.get(TRUST_LABEL) == TRUST_LOW:
        return []
    return parse_label(labels.get(HONEY_LABEL))
