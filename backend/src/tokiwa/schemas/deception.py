"""Deception (Mirage) API models that are not part of the shared response contract.

``DeceptionAsset`` / ``DeceptionAssetIn`` / ``DecoyRoute`` live in :mod:`tokiwa.schemas.response`.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from tokiwa.schemas.response import DeceptionAssetIn, DeceptionKind


class DeceptionAssetUpdate(BaseModel):
    """PATCH /deception/assets/{id}. Omitted fields are unchanged; ``kind`` is immutable."""

    name: str | None = None
    path: str | None = None
    token: str | None = None
    content_template: str | None = None
    description: str | None = None
    enabled: bool | None = None
    # Audit #226: moving the asset to another path, or enabling it, is refused (409) while the upstream answers that
    # path with 2xx/3xx (seen by the Gate). true = do it anyway (recorded in the audit log). Never stored.
    force: bool = False


class DeceptionAssetCreate(DeceptionAssetIn):
    """POST /deception/assets: the asset plus ``force`` (audit #226).

    ``force: true`` creates a decoy on a path the upstream already answers with 2xx/3xx (the 409 says what was seen);
    it is recorded in the audit log and is not part of the stored asset. Kept out of :class:`DeceptionAssetIn`
    because ``DeceptionAsset`` (the response) inherits from it.
    """

    force: bool = False


class SeedSkip(BaseModel):
    """A default decoy that was not created at startup because the upstream already serves its path."""

    name: str
    kind: DeceptionKind
    path: str
    reason: str = "upstream_route"
    upstream_events: int
    at_least: bool = False
    last_seen: datetime
    last_status: int


class UpstreamCheckStatus(BaseModel):
    enabled: bool
    window_days: int
    max_events: int
    # False: the Gate has reported no gate.http event in the window, so the check has nothing to compare with
    # (a new environment): a decoy created now is created unverified.
    gate_events_in_window: bool


class DeceptionDiagnostics(BaseModel):
    """GET /deception/diagnostics (audit #226)."""

    upstream_check: UpstreamCheckStatus
    seed_skipped: list[SeedSkip] = Field(default_factory=list)
    # Default decoy paths created at the last start without a check (no gate.http events yet).
    seed_unverified: list[str] = Field(default_factory=list)


class DeceptionPreviewVariant(BaseModel):
    """One of the hidden texts a response may carry (``deception.canary_per_response``)."""

    style: Literal["instruction", "discovery"]
    body: str


class DeceptionPreview(BaseModel):
    """GET /deception/preview/{id}: exactly what the Gate serves for the asset (or injects, path=None)."""

    asset_id: str
    path: str | None
    content_type: str
    body: str
    status_code: int = 200
    headers: dict[str, str] = Field(default_factory=dict)
    # False when the Gate does not serve it with the current settings (asset disabled, feature switched off,
    # honeytoken without path = planted elsewhere by the operator).
    served: bool = True
    # Other routes produced by the same asset (e.g. the AI-canary landing prefix, labyrinth pages)
    extra_paths: list[str] = Field(default_factory=list)
    # The asset's values (canary, honeytoken) that occur in ``body``: what the UI marks. Not only ``token`` - with
    # ``gate_derive_key`` or a development note (ADR-0010 S3) the text holds another value.
    values: list[str] = Field(default_factory=list)
    # Hidden text of upstream pages: the Gate picks one of these per response and makes a new value for it (``body`` is the
    # first). The value shown is a valid example: a request that uses it trips. Empty = the text is always ``body``.
    variants: list[DeceptionPreviewVariant] = Field(default_factory=list)
