"""Disk spool for the Gate's outgoing events (audit #193, follow-up of #55).

The shipper keeps at most ``max_queue`` events in memory. While the TOKIWA server is down or slow a flood of
requests with query strings fills that queue and pushes the attack that came before it out (the drops are
reported, but the events are gone). The spool moves the oldest events above a high-water mark to append-only
files and sends them, oldest first, once the server answers again.

Format and failure behaviour (deliberate):

- Segments ``spool-<seq>.jsonl`` in a directory that is created ``0700``; files are created ``0600``. One line per
  event: ``P\\t<json>`` (plain page view) or ``N\\t<json>`` (anything else), so a start-up scan can count both
  without parsing. Only events that went through the redaction of :class:`~tokiwa.gate.capture.EventBuilder`
  are written; nothing is added.
- Append-only, one ``write`` per chunk and an ``fsync`` per spill. A crash can leave one torn last line: a line that
  does not parse is skipped and counted (``corrupt``), never fatal. After a restart a leftover segment is only
  read, never appended to (the first spill opens a new segment), so a torn tail cannot swallow a good line.
- Bounded: when the total size exceeds ``max_bytes`` the oldest segment is deleted and its events are returned as
  *dropped*, so the shipper reports them through the existing ``gate.health`` / ``sensor.events_dropped`` path.
- Delivery is at-least-once: a segment is deleted when every line of it was handed to the server, and the read
  position is only in memory, so after a crash the part of one segment that was already sent is sent again (the
  event ids are kept; the server stores an id once). Segments are small (<= 1 MiB) to keep that window short.
- Not usable (not writable, not a directory ...): :meth:`Spool.open` raises ``OSError`` and the shipper runs with
  memory only, with a warning.

All methods are synchronous blocking I/O: the shipper calls them through ``asyncio.to_thread`` under one lock, never
from the request path.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from tokiwa.schemas.events import Event

log = logging.getLogger(__name__)

SEGMENT_RE = re.compile(r"^spool-(\d{10})\.jsonl$")
MAX_SEGMENT_BYTES = 1024 * 1024
MIN_SEGMENT_BYTES = 64 * 1024
PLAIN = b"P\t"
NOTABLE = b"N\t"


@dataclass
class Segment:
    seq: int
    path: Path
    size: int
    lines: int
    notable: int
    read_offset: int = 0
    consumed: int = 0  # lines at the front already handed to the server

    @property
    def remaining(self) -> int:
        return max(0, self.lines - self.consumed)


@dataclass
class Peek:
    events: list[Event]
    seq: int  # segment the lines came from
    offset: int  # read position after them
    lines: int  # lines consumed (valid + corrupt)
    corrupt: int


@dataclass
class Appended:
    written: int = 0
    dropped: int = 0  # events deleted to keep the spool under its size cap
    dropped_notable: int = 0
    bytes: int = 0


@dataclass
class Spool:
    directory: Path
    max_bytes: int
    segment_bytes: int = MAX_SEGMENT_BYTES
    segments: list[Segment] = field(default_factory=list)
    _current: Segment | None = None
    _next_seq: int = 1

    def __post_init__(self) -> None:
        self.segment_bytes = max(MIN_SEGMENT_BYTES, min(self.segment_bytes, self.max_bytes // 4))

    # ------------------------------------------------------------------------------------------ state
    @property
    def events(self) -> int:
        return sum(s.remaining for s in self.segments)

    @property
    def size(self) -> int:
        return sum(s.size for s in self.segments)

    # ------------------------------------------------------------------------------------------- open
    def open(self) -> None:
        """Create the directory, prove it is writable, and take stock of segments a previous run left."""
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            self.directory.chmod(0o700)
        probe = self.directory / ".probe"
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, b"ok")
        finally:
            os.close(fd)
        probe.unlink()
        found: list[Segment] = []
        for path in sorted(self.directory.iterdir()):
            m = SEGMENT_RE.match(path.name)
            if not m or not path.is_file():
                continue
            with contextlib.suppress(OSError):
                path.chmod(0o600)
            lines = notable = 0
            with path.open("rb") as f:
                for line in f:
                    lines += 1
                    notable += line.startswith(NOTABLE)
            found.append(Segment(int(m.group(1)), path, path.stat().st_size, lines, notable))
        self.segments = [s for s in found if s.lines]
        for s in found:
            if not s.lines:
                with contextlib.suppress(OSError):
                    s.path.unlink()
        self._current = None  # never append to a leftover (it may end in a torn line)
        self._next_seq = (self.segments[-1].seq + 1) if self.segments else 1

    # ------------------------------------------------------------------------------------------ write
    def append(self, items: list[tuple[bool, Event]]) -> Appended:
        """Write ``(is_notable, event)`` items, oldest first. Raises ``OSError`` when the disk refuses."""
        out = Appended()
        chunk: list[bytes] = []
        chunk_lines = chunk_notable = chunk_bytes = 0

        def flush() -> None:
            nonlocal chunk, chunk_lines, chunk_notable, chunk_bytes
            if not chunk:
                return
            seg = self._segment_for_write()
            data = b"".join(chunk)
            fd = os.open(seg.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view) :]
                os.fsync(fd)
            finally:
                os.close(fd)
            seg.size += len(data)
            seg.lines += chunk_lines
            seg.notable += chunk_notable
            out.written += chunk_lines
            out.bytes += len(data)
            chunk, chunk_lines, chunk_notable, chunk_bytes = [], 0, 0, 0

        for notable, event in items:
            line = (
                (NOTABLE if notable else PLAIN)
                + event.model_dump_json(exclude_none=True).encode("utf-8")
                + b"\n"
            )
            chunk.append(line)
            chunk_lines += 1
            chunk_notable += 1 if notable else 0
            chunk_bytes += len(line)
            cur = self._current
            if (cur.size if cur else 0) + chunk_bytes >= self.segment_bytes:
                flush()
                self._current = None  # full: the next chunk opens a new segment
        flush()
        self._enforce_cap(out)
        return out

    def _segment_for_write(self) -> Segment:
        if self._current is None:
            seq = self._next_seq
            self._next_seq += 1
            path = self.directory / f"spool-{seq:010d}.jsonl"
            self._current = Segment(seq, path, 0, 0, 0)
            self.segments.append(self._current)
        return self._current

    def _enforce_cap(self, out: Appended) -> None:
        while self.size > self.max_bytes and len(self.segments) > 1:
            seg = self.segments.pop(0)
            if seg is self._current:  # cannot be the only one left here, but never keep a dangling pointer
                self._current = None
            out.dropped += seg.remaining
            out.dropped_notable += min(seg.notable, seg.remaining)
            with contextlib.suppress(OSError):
                seg.path.unlink()
        if out.dropped:
            log.warning(
                "gate spool over its %d-byte cap: dropped the oldest %d events (%d not plain page views)",
                self.max_bytes,
                out.dropped,
                out.dropped_notable,
            )

    # ------------------------------------------------------------------------------------------- read
    def peek(self, n: int) -> Peek | None:
        """The next up to ``n`` events from the oldest segment, without consuming them. None when nothing is left."""
        while self.segments and self.segments[0].remaining == 0:
            self._retire(self.segments[0])
        if not self.segments:
            return None
        seg = self.segments[0]
        events: list[Event] = []
        corrupt = lines = 0
        offset = seg.read_offset
        with seg.path.open("rb") as f:
            f.seek(offset)
            while len(events) < n:
                raw = f.readline()
                if not raw:
                    break
                offset += len(raw)
                lines += 1
                event = _parse(raw)
                if event is None:
                    corrupt += 1
                else:
                    events.append(event)
        if lines == 0:
            return None
        return Peek(events, seg.seq, offset, lines, corrupt)

    def commit(self, peek: Peek) -> None:
        """The events of ``peek`` were handed over (or rejected for good): forget them."""
        if not self.segments or self.segments[0].seq != peek.seq:
            return  # the segment was dropped by the size cap in the meantime
        seg = self.segments[0]
        seg.read_offset = peek.offset
        seg.consumed += peek.lines
        if seg.remaining == 0:
            self._retire(seg)  # also the one being written: the next spill opens a new segment

    def _retire(self, seg: Segment) -> None:
        with contextlib.suppress(OSError):
            seg.path.unlink()
        if seg is self._current:
            self._current = None
        if seg in self.segments:
            self.segments.remove(seg)


def _parse(raw: bytes) -> Event | None:
    if not raw.endswith(b"\n") or raw[:2] not in (PLAIN, NOTABLE):
        return None  # a torn last line (crash mid-write) or garbage
    try:
        return Event.model_validate_json(raw[2:])
    except ValueError:
        return None
