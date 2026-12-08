"""Fitting the evidence events into the prompt's size budget, one event at a time (audit #58).

Why per event: the evidence block used to be one JSON list cut at the end, so a few events whose header names fill
15 KB each left the model with the first two events and no sign that 23 others (with the actual payloads) were cut.
Here every event gets its own budget:

* The total (``triage.evidence_block_chars``) is shared fairly (*water-filling*): an event that needs less than its
  equal share leaves the rest to the others, nobody gets more than ``triage.evidence_event_max_chars``.
* An event over its budget is shrunk through :data:`PROFILES`, which give up the sender-chosen, low-signal fields
  first (header names, header values) and the request identity last (path, query, body head). The event id and the
  source address survive every profile; the result is always valid JSON (no hard cut in the middle of an event).
* An event that does not fit even as a stub is left out *and reported* (``omitted``), and the caller removes its id
  from the ids the model may cite: a model can only cite what it was shown.

Where to adjust: :data:`PROFILES` (how hard each field is clipped, in order), :data:`MIN_EVENT_CHARS` (below this
share, fewer events are shown with a usable size instead of all of them as stubs).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from tokiwa.llm.prompting import clip_strings, prepare_payload, render_json
from tokiwa.schemas.events import Event


@dataclass(frozen=True)
class Profile:
    """How much of each field group one shrink step keeps (characters; 0 drops the field)."""

    names: int  # header_order entries
    name_chars: int
    header_chars: int  # value length of the kept headers; 0 drops all headers
    header_keys: tuple[str, ...] | None  # None = every allow-listed header
    body: int
    query: int
    path: int
    other: int  # host, tags and every non-HTTP field


# Ordered from generous to austere; the first profile that fits an event's budget wins.
PROFILES: tuple[Profile, ...] = (
    Profile(30, 64, 512, None, 512, 1024, 1024, 512),
    Profile(10, 32, 160, None, 400, 400, 400, 256),
    Profile(0, 0, 96, ("user-agent", "content-type"), 300, 300, 300, 128),
    Profile(0, 0, 0, None, 200, 200, 200, 64),
    Profile(0, 0, 0, None, 100, 100, 100, 32),
    Profile(0, 0, 0, None, 48, 64, 64, 0),
)
# Smallest useful share of the budget for one event. With less per event, fewer events are shown (each usable)
# instead of all of them as stubs.
MIN_EVENT_CHARS = 240
_STUB_PATH_CHARS = 48
_ALWAYS = ("id", "ts", "kind", "dataset", "src", "dst")
_HTTP_SCALARS = ("status", "duration_ms", "response_size", "request_body_size")
# Separators the assembled list adds: "[\n" + ",\n" between events + "\n]", plus the note about omitted events.
_LIST_OVERHEAD = 4
_SEPARATOR = ",\n"
_OMITTED_NOTE_CHARS = 64


def _clipped(value: Any, limit: int) -> Any:
    return clip_strings(value, limit) if limit > 0 else None


def _apply_http(http: dict[str, Any], p: Profile) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in http.items():
        if key in ("method", *_HTTP_SCALARS):
            out[key] = value
        elif key == "host":
            if p.other:
                out[key] = _clipped(value, p.other)
        elif key == "path":
            out[key] = _clipped(value, p.path)
        elif key == "query":
            if p.query:
                out[key] = _clipped(value, p.query)
        elif key == "body_head":
            if p.body:
                out[key] = _clipped(value, p.body)
        elif key == "content_type":
            if p.other:
                out[key] = _clipped(value, min(p.other, 64))
        elif key == "headers":
            if p.header_chars and isinstance(value, dict):
                keep = {
                    k: clip_strings(v, p.header_chars)
                    for k, v in value.items()
                    if p.header_keys is None or k in p.header_keys
                }
                if keep:
                    out[key] = keep
        elif key == "header_order" and p.names and isinstance(value, list):
            out[key] = [clip_strings(str(n), p.name_chars) for n in value[: p.names]]
    return out


def apply_profile(event: dict[str, Any], p: Profile) -> dict[str, Any]:
    """The event (a prepared :func:`tokiwa.triage.evidence.compact_event` dict) cut down to profile ``p``."""
    out: dict[str, Any] = {}
    for key, value in event.items():
        if key in _ALWAYS:
            out[key] = value
        elif key == "http" and isinstance(value, dict):
            out[key] = _apply_http(value, p)
        elif p.other:
            out[key] = clip_strings(value, p.other)
    return out


def stub_event(event: dict[str, Any]) -> dict[str, Any]:
    """Last resort: who (id, time, source) and what was requested (method, the start of the path)."""
    out: dict[str, Any] = {k: event[k] for k in ("id", "ts", "src") if k in event}
    http = event.get("http")
    if isinstance(http, dict):
        stub = {"method": http.get("method"), "path": clip_strings(http.get("path") or "", _STUB_PATH_CHARS)}
        out["http"] = {k: v for k, v in stub.items() if v}
    return out


def _render(event: dict[str, Any]) -> str:
    return render_json(event, sort_keys=False)


def _fit_one(event: dict[str, Any], budget: int) -> str | None:
    for profile in PROFILES:
        text = _render(apply_profile(event, profile))
        if len(text) <= budget:
            return text
    text = _render(stub_event(event))
    return text if len(text) <= budget else None


def _share_cap(sizes: Sequence[int], capacity: int, max_each: int) -> int:
    """Largest per-event cap ``c <= max_each`` with ``sum(min(size, c)) <= capacity`` (water-filling)."""
    lo, hi = 0, max_each
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if sum(min(s, mid) for s in sizes) <= capacity:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _priority_order(n: int) -> list[int]:
    """Indices ordered by how much they are worth keeping when not all events fit: first, last, second, ..."""
    order: list[int] = []
    lo, hi = 0, n - 1
    while lo <= hi:
        order.append(lo)
        if hi != lo:
            order.append(hi)
        lo, hi = lo + 1, hi - 1
    return order


@dataclass(frozen=True)
class FittedEvents:
    text: str  # JSON list of the shown events (already escaped), at most the requested total
    shown: list[str]  # ids of the events in ``text`` (in input order)
    omitted: int  # events that did not fit at all


def fit_events(
    events: Sequence[Event],
    compact: Callable[[Event], dict[str, Any]],
    *,
    total_chars: int,
    event_max_chars: int,
) -> FittedEvents:
    """Render ``events`` as one JSON list of at most ``total_chars`` characters, every event within its own share."""
    prepared = [prepare_payload(compact(e)) for e in events]
    n = len(prepared)
    capacity = total_chars - _LIST_OVERHEAD - len(_SEPARATOR) * (n + 1) - _OMITTED_NOTE_CHARS
    # P0: natural size = what each event needs in the most generous profile.
    natural = [len(_render(apply_profile(ev, PROFILES[0]))) for ev in prepared]
    chosen = list(range(n))
    if n and capacity // n < MIN_EVENT_CHARS:
        keep = max(1, capacity // MIN_EVENT_CHARS)
        chosen = sorted(_priority_order(n)[:keep])
    cap = _share_cap([natural[i] for i in chosen], max(0, capacity), event_max_chars) if chosen else 0
    texts: dict[int, str] = {}
    for i in chosen:
        budget = min(natural[i], cap, event_max_chars)
        text = _fit_one(prepared[i], budget)
        if text is not None:
            texts[i] = text
    shown_idx = sorted(texts)
    parts = [texts[i] for i in shown_idx]
    omitted = n - len(shown_idx)
    if omitted:
        parts.append(_render({"omitted_events": omitted}))
    body = _SEPARATOR.join(parts)
    return FittedEvents(
        text=f"[\n{body}\n]" if parts else "[]",
        shown=[events[i].id for i in shown_idx],
        omitted=omitted,
    )
