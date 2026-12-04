"""Fixtures of the detect tests."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from tokiwa.config import Settings
from tokiwa.detect.base import Detector
from tokiwa.detect.engine import DetectionEngine


@pytest.fixture
def det(settings: Settings) -> Callable[[str], Detector]:
    """``det("web.nosql_injection")`` -> that detector, built the way the engine builds them."""
    all_ = DetectionEngine(settings).all_detectors()
    return lambda rule_id: all_[rule_id]
