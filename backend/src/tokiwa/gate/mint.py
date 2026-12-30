"""Another hidden text with another value in every HTML response (``GatePolicy.canary_mint``, ADR-0010 S3).

The server renders the texts, with ``{{MINT:<slot>}}`` where a value goes; the Gate picks one per response, makes the value
(:mod:`tokiwa.deception.minted`) and says in the event which response carried which random part (label ``gate.canary_served``).
It also recognises such a value when it comes back: under ``/api/internal/<value>`` (:meth:`CanaryMinter.landing`) and in the places
that are masked before the event is sent (:mod:`tokiwa.gate.honeyscan`).

A policy without the field - an older server, or no canary asset - leaves everything to ``html_injection`` as before.
"""

from __future__ import annotations

import re
import secrets
from functools import lru_cache

from tokiwa.deception import minted
from tokiwa.deception.honey_label import format_served
from tokiwa.deception.minted import Minted, MintIndex
from tokiwa.deception.templates import CANARY_PATH_PREFIX
from tokiwa.gate.htmlcheck import check_html, decoy_problem
from tokiwa.schemas.honey import CanaryMint, MintKind, MintText
from tokiwa.schemas.response import DeceptionKind, DecoyRoute

_JSON = "application/json"
# On a path normalised by ``gate.policy.match_key`` (lower case, dot segments resolved). A prefix route, like the stored values'.
_LANDING = re.compile(
    rf"{re.escape(CANARY_PATH_PREFIX)}({minted.PREFIX}[0-9a-z]{{{minted.VALUE_CHARS - len(minted.PREFIX)}}})"
)
# Stands for a value while a text is checked: same length and alphabet as the real ones.
_SAMPLE = {
    slot.value: minted.PREFIX + "0" * (minted.VALUE_CHARS - len(minted.PREFIX)) for slot in minted.SLOTS
}


def _key(kind: MintKind) -> bytes | None:
    try:
        key = bytes.fromhex(kind.key or "")
    except ValueError:
        return None
    return key if len(key) >= 16 else None


@lru_cache(maxsize=512)
def _fits(html: str, charset: str) -> bool:
    """Can ``html`` be written in ``charset`` as it is? What cannot becomes ``&#...;``, and a comment shows that literally."""
    try:
        html.encode(charset)
    except UnicodeEncodeError:
        return False
    return True


def sanitize_mint(mint: CanaryMint) -> tuple[CanaryMint, list[str]]:
    """``mint`` without the content the Gate refuses to serve, and why: the same allowlist as for ``html_injection`` and the
    decoys (audit #139), applied to every text with an example value in it."""
    reasons: list[str] = []
    texts: list[MintText] = []
    for text in mint.texts:
        shown = minted.fill(text.html, _SAMPLE)
        problem = check_html(shown, "snippet") if shown is not None else "unknown_mark"
        if problem is None:
            texts.append(text)
        else:
            reasons.append(f"canary_mint:{text.slot}:{problem}")
    kinds: list[MintKind] = []
    for kind in mint.kinds:
        ask = kind.challenge
        if ask is not None:
            problem = decoy_problem(ask.content_type, ask.body, ask.status_code, {})
            if problem is not None:
                reasons.append(f"canary_mint:{kind.slot}:challenge:{problem}(dropped, decoy still served)")
                kind = kind.model_copy(update={"challenge": None})
        kinds.append(kind)
    return mint.model_copy(update={"kinds": kinds, "texts": texts}), reasons


class CanaryMinter:
    """``GatePolicy.canary_mint`` compiled: keys filled in, contents checked. Empty (and falsy) without one."""

    def __init__(self, mint: CanaryMint | None = None) -> None:
        self._kinds: dict[tuple[str, str], tuple[MintKind, bytes]] = {}
        for kind in mint.kinds if mint is not None else ():
            key = _key(kind)
            if key is not None:
                self._kinds.setdefault((kind.asset_id, kind.slot), (kind, key))
        self.index = MintIndex((a, s, key) for (a, s), (_, key) in self._kinds.items())
        # asset -> slot (which kind of text) -> texts. A text whose value cannot be made is not a text to serve.
        self._texts: dict[str, dict[str, list[str]]] = {}
        for text in mint.texts if mint is not None else ():
            if all((text.asset_id, slot) in self._kinds for slot in minted.marks_in(text.html)):
                self._texts.setdefault(text.asset_id, {}).setdefault(text.slot, []).append(text.html)
        self._slots = sorted({slot for by_slot in self._texts.values() for slot in by_slot})

    def __bool__(self) -> bool:
        return bool(self._kinds)

    @property
    def injects(self) -> bool:
        """Is there a text to insert? Without one the Gate only recognises values from before."""
        return bool(self._texts)

    def __len__(self) -> int:
        """Number of texts to choose from."""
        return sum(len(texts) for by_slot in self._texts.values() for texts in by_slot.values())

    def compose(self, charset: str | None = "utf-8") -> tuple[str, str]:
        """``(hidden HTML, label)`` for one response. ``charset``: of the page, None = unknown (only ASCII is safe).

        First the kind, then a text of that kind, so an instruction and a development note are equally likely however many
        texts each has. All assets use the same kind - an instruction next to a "leftover" note would give both away - except
        one that has no text of it (an operator's own template): that one is in every response.
        """
        slot = secrets.choice(self._slots)
        parts: list[str] = []
        made: list[Minted] = []
        for asset_id, by_slot in self._texts.items():
            texts = by_slot.get(slot) or [text for others in by_slot.values() for text in others]
            html = secrets.choice([text for text in texts if _fits(text, charset or "ascii")] or texts)
            values: dict[str, str] = {}
            for name in sorted(minted.marks_in(html)):
                nonce = minted.new_nonce()
                values[name] = minted.value_for(self._kinds[asset_id, name][1], nonce)
                made.append(Minted(asset_id, name, nonce, values[name]))
            filled = minted.fill(html, values)
            if filled is not None:
                parts.append(filled)
        return "\n".join(parts), format_served(made)

    def landing(self, key: str) -> DecoyRoute | None:
        """What answers ``key`` (a path as ``gate.policy.match_key`` returns it) when it names a value made here, else None."""
        m = _LANDING.match(key)
        hit = self.index.check(m.group(1)) if m is not None else None
        if hit is None:
            return None  # not one of ours: a path of the application, for all the Gate knows
        kind, _ = self._kinds[hit.asset_id, hit.slot]
        body = minted.fill(kind.landing, {hit.slot: hit.value})
        if body is None:
            return None
        return DecoyRoute(
            asset_id=hit.asset_id,
            kind=DeceptionKind.AI_CANARY.value,
            path=f"{CANARY_PATH_PREFIX}{hit.value}*",
            content_type=_JSON,
            body=body,
            headers={"Cache-Control": "no-store"},
            challenge=kind.challenge,
        )
