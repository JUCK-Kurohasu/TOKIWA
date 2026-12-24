"""What the Gate policy says about honeytoken / AI-canary values beyond the decoy bodies themselves.

Lives in its own module (new schemas, not a change of an existing model): :class:`HoneyDerivation` and :class:`HoneyRef` are
carried by :class:`tokiwa.schemas.response.GatePolicy`, :class:`DecoyChallenge` by :class:`tokiwa.schemas.response.DecoyRoute`.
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
