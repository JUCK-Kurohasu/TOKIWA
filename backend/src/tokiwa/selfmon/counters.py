"""In-process counters for ``/api/v1/metrics``. Per worker process, since the process started (like ingest_guard)."""

from __future__ import annotations

from collections import Counter

_counts: Counter[str] = Counter()

# Names are fixed here so that a typo in a call site cannot create a new metric series.
INGEST_BATCHES_ACCEPTED = "ingest_batches_accepted"
INGEST_BATCHES_THROTTLED = "ingest_batches_throttled"  # 429
INGEST_BATCHES_STORAGE_ERROR = "ingest_batches_storage_error"  # 503
INGEST_BATCHES_RESERVED = "ingest_batches_reserved_dataset"  # 422: a reserved dataset (tokiwa.*)
INGEST_EVENTS_ACCEPTED = "ingest_events_accepted"
INGEST_EVENTS_DUPLICATE = "ingest_events_duplicate"
INGEST_HEARTBEATS = "ingest_heartbeats"
KNOWN = frozenset(
    {
        INGEST_BATCHES_ACCEPTED,
        INGEST_BATCHES_THROTTLED,
        INGEST_BATCHES_STORAGE_ERROR,
        INGEST_BATCHES_RESERVED,
        INGEST_EVENTS_ACCEPTED,
        INGEST_EVENTS_DUPLICATE,
        INGEST_HEARTBEATS,
    }
)


def inc(name: str, n: int = 1) -> None:
    if name in KNOWN and n > 0:
        _counts[name] += n


def get(name: str) -> int:
    return int(_counts.get(name, 0))


def reset() -> None:
    _counts.clear()
