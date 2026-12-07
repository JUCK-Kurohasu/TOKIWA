"""Retention tests: module-level caches (capacity state, ingest statistics, buckets) must not leak between tests."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from tokiwa.retention import capacity, ingest_guard


@pytest.fixture(autouse=True)
def _reset_retention_state() -> Iterator[None]:
    capacity.reset()
    ingest_guard.reset_stats()
    ingest_guard.limiter.reset()
    yield
    capacity.reset()
    ingest_guard.reset_stats()
    ingest_guard.limiter.reset()
