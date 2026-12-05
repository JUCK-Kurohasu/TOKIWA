"""Shared helpers of the API-attack detector tests (audit #50): ``from api_helpers import J, run``."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from tokiwa.config import Settings
from tokiwa.detect.base import Detector
from tokiwa.detect.context import DetectionContext
from tokiwa.schemas.events import Event

J = {"content-type": "application/json"}
FORM = {"content-type": "application/x-www-form-urlencoded"}


async def run(
    detector: Detector,
    settings: Settings,
    make_http_event: Callable[..., Event],
    path: str = "/",
    ctx: DetectionContext | None = None,
    **kw: Any,
) -> list[Any]:
    ev = make_http_event(path, **kw)
    return await detector.process(ev, ctx or DetectionContext(settings))
