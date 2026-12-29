"""What the Gate policy says about honeytoken / AI-canary values beyond the decoy bodies themselves.

Lives in its own module (new schemas, not a change of an existing model): :class:`HoneyDerivation`, :class:`HoneyRef` and
:class:`CanaryMint` are carried by :class:`tokiwa.schemas.response.GatePolicy`, :class:`DecoyChallenge` by
:class:`tokiwa.schemas.response.DecoyRoute`.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class HoneyDerivation(BaseModel):
    """Present when the policy holds placeholders instead of honeytoken values.

    ``key_fingerprint`` is a short, non-reversible check value of the derivation key (not the key): the Gate compares
    it with its own and refuses to serve placeholder content when they differ, because values derived with another key
    would never trip a detector. It is no secret (8 hex characters of an HMAC of a fixed label).
    """

    version: int = Field(default=1, ge=1)
    key_fingerprint: str = Field(max_length=64)


class HoneyRef(BaseModel):
    """One honey value the Gate serves, as ``(asset id, slot)`` plus - in plain mode only - the value (#29, ADR-0010 S2).

    The Gate looks for these values in the *raw* request (before redaction) and labels the event with the asset id,
    the slot and where it was found (:mod:`tokiwa.deception.honey_label`), never the value.

    No new exposure: the server lists a value only when it already occurs in a decoy path / body / header or in the
    HTML snippet of the same policy (plain mode), or lists no value at all (derive mode, ``deception.gate_derive_key``:
    the Gate derives it from the asset id, the slot and its own key).
    """

    asset_id: str = Field(max_length=64)
    slot: str = Field(max_length=32)
    value: str | None = Field(default=None, max_length=256)


class DecoyChallenge(BaseModel):
    """What a decoy answers until the request carries one of its asset's values in ``header`` (ADR-0010 S3).

    Used by the console that a hidden development note mentions: ``GET /api/internal/<value>/`` alone is something a link can
    make anybody send, so the answer is a 401 that names the header, and only a value in the header gets the (fake) index.
    Names the slot instead of the value: the Gate already knows the values it serves (:class:`HoneyRef`). No
    ``WWW-Authenticate``: a visitor lured onto the path must not get a login dialog. A Gate from before this field ignores it
    and answers with the decoy body right away.
    """

    header: str = Field(min_length=1, max_length=64)
    slot: str = Field(max_length=32)
    status_code: int = 401
    content_type: str = "application/json"
    body: str = ""


class MintKind(BaseModel):
    """One asset and slot the Gate makes values for (:class:`CanaryMint`), and what the path of such a value answers.

    Not a :class:`tokiwa.schemas.response.DecoyRoute`: the path is always ``/api/internal/<value>*`` with a value whose MAC the
    Gate has checked, so the policy cannot make it answer anything else here.
    """

    asset_id: str = Field(max_length=64)
    slot: str = Field(max_length=32)
    # Hex key of the MAC, in plain mode only (like :attr:`HoneyRef.value`): with ``deception.gate_derive_key`` the Gate derives
    # it from its own key. Whoever has it can make valid values, so it stays out of repr() and logs.
    key: str | None = Field(default=None, max_length=128, repr=False)
    landing: str = ""  # JSON body; ``{{MINT:<slot>}}`` = the value of the request
    challenge: DecoyChallenge | None = None


class MintText(BaseModel):
    """One hidden text (HTML) of an asset; ``{{MINT:<slot>}}`` marks where a value goes."""

    asset_id: str = Field(max_length=64)
    # Which kind of text it is: "canary" (instruction to AI agents) | "discovery" (development note).
    slot: str = Field(max_length=32)
    html: str


class CanaryMint(BaseModel):
    """Makes the HTML snippet different in every response (ADR-0010 S3): the texts to choose from, and the keys for the values.

    For each response the Gate picks a kind, then a text of that kind, and fills in new values
    (:mod:`tokiwa.deception.minted`). ``kinds`` is there whenever an asset can have been read this way - also while ``texts`` is
    empty (``deception.canary_per_response`` off) - because somebody may still hold a value from before.

    :attr:`tokiwa.schemas.response.GatePolicy.html_injection` stays in the policy: a Gate from before this field ignores it and
    inserts that fixed snippet, and so does a Gate that does not know ``version``.
    """

    version: int = Field(default=1, ge=1)
    kinds: list[MintKind] = Field(default_factory=list)
    texts: list[MintText] = Field(default_factory=list)
