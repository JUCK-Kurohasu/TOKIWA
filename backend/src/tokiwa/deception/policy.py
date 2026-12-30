"""Interface used by the gate-policy endpoint (respond module) to obtain decoys.

OWNER: deception module.

``build_gate_decoys()`` returns the decoy routes of all *enabled* assets (pre-rendered bodies; exact paths and
``*`` prefix routes) and the hidden AI-canary snippet the Gate inserts into upstream HTML
(``None`` when ``deception.ai_canaries`` / ``deception.html_injection`` is off or no path-less canary exists).
``html_injection_positions()`` says where (``GatePolicy.html_injection_positions``), and ``canary_mint()`` lets the Gate insert
another text with another value into every response instead (ADR-0010 S3).

Gate expectations (docs/deception.md "Gate との約束"): exact routes win over prefix routes, longest prefix wins;
decoy responses are recorded as ONE event with ``deception.asset_id`` set.
"""

from __future__ import annotations

from tokiwa.config import get_settings
from tokiwa.schemas.honey import CanaryMint, HoneyDerivation, HoneyRef
from tokiwa.schemas.response import DecoyRoute


def html_injection_positions() -> list[str]:
    """Where the Gate inserts the snippet (``deception.html_injection_positions``, audit #41), de-duplicated."""
    return list(dict.fromkeys(get_settings().deception.html_injection_positions))


def html_injection_exclude_paths() -> list[str]:
    """Path prefixes the Gate does not inject into (``deception.html_injection_exclude_paths``, audit #223), de-duplicated."""
    return list(dict.fromkeys(get_settings().deception.html_injection_exclude_paths))


async def build_gate_decoys() -> tuple[list[DecoyRoute], str | None]:
    """Return (decoy routes served by the gate, optional HTML snippet injected into upstream HTML)."""
    if not get_settings().deception.enabled:
        return [], None
    from tokiwa.deception.service import gate_decoys

    return await gate_decoys()


async def canary_mint() -> CanaryMint | None:
    """Hidden texts and keys for a value per response (``GatePolicy.canary_mint``); None = no asset for it, or canaries off."""
    if not get_settings().deception.enabled:
        return None
    from tokiwa.deception.service import gate_canary_mint

    return await gate_canary_mint()


async def honey_refs() -> list[HoneyRef]:
    """The honey values served by :func:`build_gate_decoys`, as refs for the Gate's pre-redaction scan (audit #29)."""
    if not get_settings().deception.enabled:
        return []
    from tokiwa.deception.service import gate_honey_refs

    return await gate_honey_refs()


async def honey_derivation() -> HoneyDerivation | None:
    """Set when the decoys above hold placeholders the Gate derives itself (audit #233, ``deception.gate_derive_key``)."""
    if not get_settings().deception.enabled:
        return None
    from tokiwa.deception.service import gate_derivation

    return await gate_derivation()
