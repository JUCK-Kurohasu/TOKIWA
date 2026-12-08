"""Preview of how the vulnerability matcher reads an installed version (audit #120).

The asset form shows this next to the version field so that an analyst entering ``2.4.49-1`` sees that matching will
use ``2.4.49``. The rules live in :func:`tokiwa.intel.matcher.split_version` only; the UI never re-implements them.
"""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Query
from pydantic import BaseModel

from tokiwa.api.deps import CurrentUser
from tokiwa.intel.matcher import split_version

router = APIRouter(prefix="/api/v1/intel", tags=["intel"])


class VersionPreview(BaseModel):
    input: str
    upstream: str
    revision: str | None = None  # what was set aside ("-1", ".RELEASE", "epoch 1, -1"); None = nothing
    kind: Literal["distro", "maven", "build"] | None = None
    normalized: bool = False  # True when ``upstream`` differs from ``input``


@router.get("/version-preview", response_model=VersionPreview)
async def version_preview(
    _: CurrentUser,
    version: Annotated[str, Query(max_length=128)] = "",
    ecosystem: Annotated[str | None, Query(max_length=64)] = None,
) -> VersionPreview:
    sp = split_version(version, ecosystem)
    return VersionPreview(
        input=sp.original,
        upstream=sp.upstream,
        revision=sp.revision,
        kind=sp.kind,  # type: ignore[arg-type]
        normalized=sp.normalized,
    )
