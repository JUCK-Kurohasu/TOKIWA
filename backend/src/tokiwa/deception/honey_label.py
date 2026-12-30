"""The labels with which the Gate names honey values without showing them (audit #29, ADR-0010 S2, S3).

``gate.honey_refs`` - "a honey value was in the raw request". Redaction hides the values of ``Authorization`` / ``Cookie`` /
``X-API-Key`` and of ``token=`` / ``api_key=`` parameters, so ``deception.trip`` (which reads the redacted event) never saw a
decoy value used the natural way. The Gate, which holds the values of the policy it serves, searches the raw request and ships
only *which* asset's *which* slot was found *where*: ``<asset id>:<slot>@<where>``, ``where`` = ``header:<name>`` | ``query`` |
``query:<param>`` | ``body``. A value that was made for one response (:mod:`tokiwa.deception.minted`) adds its random part:
``...@<where>#<random part>``.

``gate.canary_served`` - "this response carried these values": ``<asset id>:<slot>#<random part>``, comma separated. The same ten
characters in both labels (and in a trip) mean that the value used here was read there.

The value never travels: of one made for a response only the random part, which nobody can use without the MAC. One definition
for both sides, so the format cannot drift.

Trust is the same as for ``gate.hidden_signals``: written by the sender, so the server counts it only from a ``gate.*``
event that was not marked ``ingest.trust=low`` (an ingest-only token could otherwise forge trips).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from tokiwa.deception.minted import NONCE_CHARS, Minted

HONEY_LABEL = "gate.honey_refs"
SERVED_LABEL = "gate.canary_served"
# tokiwa.api.routes.ingest.LABEL_TRUST / TRUST_LOW (not imported: no dependency on the API layer; a test pins the values).
TRUST_LABEL = "ingest.trust"
TRUST_LOW = "low"
MAX_HITS = 12  # per event
MAX_LABEL_CHARS = 512
MAX_NAME_CHARS = 48

_NAME_CHARS = re.compile(r"[^A-Za-z0-9_.\-]")
_ENTRY = re.compile(
    r"^(?P<asset>[0-9A-Za-z_]{1,64}):(?P<slot>[a-z_]{1,32})@(?P<where>header:[A-Za-z0-9_.\-]{1,48}|query(?::[A-Za-z0-9_.\-]{1,48})?|body)"
    rf"(?:#(?P<nonce>[0-9a-z]{{{NONCE_CHARS}}}))?$"
)


@dataclass(frozen=True, slots=True)
class HoneyHit:
    asset_id: str
    slot: str
    where: str  # "header:<name>" | "query" | "query:<param>" | "body"
    nonce: str = ""  # the random part of a value made for one response; "" = the asset's stored value

    def entry(self) -> str:
        return f"{self.asset_id}:{self.slot}@{self.where}" + (f"#{self.nonce}" if self.nonce else "")


def safe_name(name: str) -> str:
    """A header / parameter name as it may appear in the label: a restricted charset, at most 48 characters."""
    return _NAME_CHARS.sub("_", name)[:MAX_NAME_CHARS] or "_"


def _join(entries: Iterable[str]) -> str:
    out: list[str] = []
    size = 0
    for e in dict.fromkeys(entries):
        if len(out) >= MAX_HITS or size + len(e) + 1 > MAX_LABEL_CHARS:
            break
        out.append(e)
        size += len(e) + 1
    return ",".join(out)


def format_label(hits: list[HoneyHit]) -> str:
    return _join(h.entry() for h in hits)


def format_served(values: Iterable[Minted]) -> str:
    """:data:`SERVED_LABEL` for the values one response carries."""
    return _join(f"{v.asset_id}:{v.slot}#{v.nonce}" for v in values)


def parse_label(value: str | None) -> list[HoneyHit]:
    """Entries of a label; anything malformed is dropped (the label is attacker-reachable input)."""
    if not value:
        return []
    hits: list[HoneyHit] = []
    for part in value[: MAX_LABEL_CHARS * 2].split(","):
        m = _ENTRY.match(part.strip())
        if m is not None and len(hits) < MAX_HITS:
            hits.append(HoneyHit(m["asset"], m["slot"], m["where"], m["nonce"] or ""))
    return hits


def trusted_hits(dataset: str, labels: Mapping[str, str]) -> list[HoneyHit]:
    """The label's entries when the event may carry it: a ``gate.*`` dataset sent with a token that has the gate scope.

    An event of a Gate dataset from a token *without* that scope is marked ``ingest.trust=low`` at ingest; its label
    could be forged, so it counts for nothing (the same rule as ``web.masked_payload``).
    """
    if not dataset.startswith("gate.") or labels.get(TRUST_LABEL) == TRUST_LOW:
        return []
    return parse_label(labels.get(HONEY_LABEL))
