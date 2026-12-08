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
