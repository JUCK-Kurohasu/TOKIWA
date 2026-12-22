"""How the Gate derives honeytoken / AI-canary values itself (audit #233).

Lives in its own module (a new schema, not a change of an existing model) and is carried by
:class:`tokiwa.schemas.response.GatePolicy.honey_derivation`.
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
