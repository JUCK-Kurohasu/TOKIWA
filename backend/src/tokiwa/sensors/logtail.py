"""``tail -F`` for log adapters: follow a file across rotation and truncation.

Rotation is detected by an identity change of the path (``st_dev``/``st_ino``): the remainder of the old file
is drained first, then the new file is read from its beginning. Truncation in place (logrotate
``copytruncate``) is detected by the size dropping below our read offset. Only complete lines are returned;
a trailing partial line is buffered until its newline arrives (or the file is rotated away).

Audit #69: after a rotation the old file is read to its end across as many polls as needed (it used to get one
read of ``max_bytes_per_poll`` and the rest was lost), and a copytruncate that happens before everything was read
is counted (``dropped_bytes``, reported in ``agent.health``). Audit #122: :meth:`FileTailer.position` is the offset of
the last fully emitted line, which the agent saves after a successful send and :meth:`FileTailer.resume_from` uses
after a restart, so lines written while the agent was down are read instead of skipped.

Audit #196: a copytruncate that regrows past our read offset before the next poll is no longer missed. The tailer
remembers a hash of the file's first bytes (:data:`positions.HEAD_BYTES`); a log only ever grows at its end, so a
changed head on the same inode means the file was rewritten in place. The same fingerprint is saved with the
position (:meth:`FileTailer.checkpoint`) and checked after a restart.

All file I/O is blocking and meant to run via ``asyncio.to_thread`` (see :class:`LogSource`).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO, Literal

from tokiwa.schemas.events import Event, EventKind
from tokiwa.sensors import positions as _positions
from tokiwa.sensors.normalize import ParseContext, ParseStats
from tokiwa.util import short_hash, utcnow

log = logging.getLogger(__name__)

StartAt = Literal["end", "beginning"]
HEALTH_DATASET = "agent.health"
HEALTH_REPORT_SECONDS = 300.0


class FileTailer:
    def __init__(
        self,
        path: str | Path,
        *,
        start_at: StartAt = "end",
        max_bytes_per_poll: int = 4 * 1024 * 1024,
        max_line_bytes: int = 1024 * 1024,
    ) -> None:
        self.path = Path(path)
        self.start_at = start_at
        self.max_bytes_per_poll = max_bytes_per_poll
        self.max_line_bytes = max_line_bytes
        self._fh: BinaryIO | None = None
        self._ident: tuple[int, int] | None = None
        self._pos = 0
        self._buf = b""
        self._started = False
        self.rotations = 0
        self.truncations = 0
        self.dropped_bytes = 0  # unread bytes lost to a copytruncate (#69)
        self._last_size = 0
        self._resume: _positions.Checkpoint | None = None  # where to continue from after a restart (#122)
        self._head: tuple[int, str] | None = None  # (length, hash) of the file's first bytes (#196)
        # A rotated-away file still being drained: (handle, identity, read position, partial line)
        self._old: tuple[BinaryIO, tuple[int, int], int, bytes] | None = None

    # -- public ---------------------------------------------------------------------------------------
    def read_lines(self) -> list[str]:
        """Return the complete lines appended since the previous call (blocking)."""
        return [line for _, line in self.read_records()]

    def read_records(self) -> list[tuple[tuple[int, int, int], str]]:
        """Like :meth:`read_lines`, each line with its position ``(dev, ino, byte offset)`` in its file."""
        first_poll = not self._started
        self._started = True
        out: list[tuple[tuple[int, int, int], str]] = []
        if self._old is not None and not self._drain_old(out):
            return out  # the rotated file is not finished yet: the new one waits, so lines stay in order
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            # Rotated away and not recreated yet: finish what is left in the old file.
            if self._fh is not None:
                out.extend(self._read_available(final=False))
            return out
        except OSError as exc:
            log.warning("cannot stat %s: %s", self.path, exc)
            return out

        ident = (st.st_dev, st.st_ino)
        if self._fh is None:
            resume = self._resume
            self._resume = None
            if resume is not None and resume.position[:2] == ident and st.st_size >= resume.offset:
                self._open(seek_end=False, offset=resume.offset)  # same file as before the restart (#122)
                if resume.head_len > 0:
                    self._head = (resume.head_len, resume.head_hash)
                    if self._head_changed():  # rewritten in place while stopped and regrown past the offset
                        log.warning(
                            "%s was rewritten while the agent was stopped (first bytes differ); reading it from "
                            "the start",
                            self.path,
                        )
                        self._restart_from_top(lost=0)
            else:
                if resume is not None:
                    log.warning(
                        "%s changed while the agent was stopped (rotated or truncated); reading it from the start",
                        self.path,
                    )
                # Honour start_at only for a file that existed when we started (and that we have no saved
                # position for); a file that appears later is entirely new content.
                self._open(seek_end=first_poll and self.start_at == "end" and resume is None)
        elif ident != self._ident:
            assert self._fh is not None and self._ident is not None
            self._old = (self._fh, self._ident, self._pos, self._buf)
            self._fh, self._ident, self._pos, self._buf = None, None, 0, b""
            self.rotations += 1
            if not self._drain_old(out):
                return out
            self._open(seek_end=False)
        elif st.st_size < self._pos or self._head_changed():
            lost = max(0, self._last_size - self._pos)
            log.warning(
                "%s was truncated in place; reading from the start (%d unread bytes lost)", self.path, lost
            )
            self._restart_from_top(lost=lost)
        self._last_size = st.st_size
        if self._fh is not None:
            out.extend(self._read_available(final=False))
        return out

    def position(self) -> tuple[int, int, int] | None:
        """``(dev, ino, offset)`` just after the last line returned (None before the file was opened)."""
        if self._fh is None or self._ident is None:
            return None
        return (*self._ident, self._pos - len(self._buf))

    def checkpoint(self) -> _positions.Checkpoint | None:
        """:meth:`position` plus the file size and head fingerprint, for the positions file (#196)."""
        pos = self.position()
        if pos is None:
            return None
        head_len, head = self._head if self._head is not None else (0, "")
        return _positions.Checkpoint(*pos, size=self._last_size, head_len=head_len, head_hash=head)

    def resume_from(self, position: tuple[int, int, int] | _positions.Checkpoint) -> None:
        """Continue from a saved position when the file is still the same one (checked on first read)."""
        self._resume = (
            position if isinstance(position, _positions.Checkpoint) else _positions.Checkpoint(*position)
        )

    def pending_bytes(self) -> int:
        """Bytes known to be unread after the last poll (a rotated file still draining, or more than one poll's worth)."""
        pending = 0
        if self._old is not None:
            with contextlib.suppress(OSError):
                pending += max(1, os.fstat(self._old[0].fileno()).st_size - self._old[2])
        if self._fh is not None:
            pending += max(0, self._last_size - self._pos)
        return pending

    def lag_bytes(self) -> int:
        """File size minus the offset after the last emitted line (a partial last line counts as lag)."""
        pos = self.position()
        return max(0, self._last_size - pos[2]) if pos is not None else 0

    def size_bytes(self) -> int:
        return self._last_size

    def read_head(self, max_bytes: int = 65536) -> list[str]:
        """First lines of the current file (for formats with a header, e.g. Zeek TSV ``#fields``)."""
        try:
            with open(self.path, "rb") as fh:
                data = fh.read(max_bytes)
        except OSError:
            return []
        head, _, _ = data.rpartition(b"\n")
        return [self._decode(chunk) for chunk in head.split(b"\n")] if head else []

    def close(self) -> None:
        if self._old is not None:
            with contextlib.suppress(OSError):
                self._old[0].close()
            self._old = None
        self._close()

    # -- internals ------------------------------------------------------------------------------------
    def _head_changed(self) -> bool:
        """True when the first bytes of the open file are not what they were (rewritten in place).

        The fingerprint covers the bytes that existed when it was taken and is extended while the file is shorter
        than HEAD_BYTES; an append-only log never changes them."""
        fh = self._fh
        if fh is None:
            return False
        try:
            if self._head is not None:
                length, digest = self._head
                fh.seek(0)
                current = fh.read(length)
                if len(current) < length or _positions.head_hash(current) != digest:
                    return True
                if length >= _positions.HEAD_BYTES:
                    return False
            fh.seek(0)
            data = fh.read(_positions.HEAD_BYTES)
        except OSError:
            return False
        if data and (self._head is None or len(data) > self._head[0]):
            self._head = (len(data), _positions.head_hash(data))
        return False

    def _restart_from_top(self, *, lost: int) -> None:
        assert self._fh is not None
        self._fh.seek(0)
        self._pos = 0
        self._buf = b""
        self._head = None
        self.truncations += 1
        self.dropped_bytes += lost
        self._head_changed()  # fingerprint of the rewritten file

    def _drain_old(self, out: list[tuple[tuple[int, int, int], str]]) -> bool:
        """Read the rotated-away file; True once it is finished (and closed)."""
        assert self._old is not None
        fh, ident, pos, buf = self._old
        fh.seek(pos)
        data = fh.read(self.max_bytes_per_poll)
        done = len(data) < self.max_bytes_per_poll
        records, buf = self._split(ident, pos - len(buf), buf + data, final=done)
        out.extend(records)
        if done:
            with contextlib.suppress(OSError):
                fh.close()
            self._old = None
            return True
        self._old = (fh, ident, pos + len(data), buf)
        return False

    def _open(self, *, seek_end: bool, offset: int = 0) -> None:
        try:
            fh = open(self.path, "rb")  # noqa: SIM115 - kept open across polls on purpose
        except OSError as exc:
            log.warning("cannot open %s: %s", self.path, exc)
            return
        # Identity of what we actually opened (the path may have been swapped since stat()).
        st = os.fstat(fh.fileno())
        self._fh = fh
        self._ident = (st.st_dev, st.st_ino)
        self._buf = b""
        self._head = None
        if seek_end:
            self._pos = fh.seek(0, os.SEEK_END)
        else:
            self._pos = offset
        self._last_size = st.st_size
        self._head_changed()  # take the head fingerprint now (a later copytruncate + regrowth must be noticed)

    def _close(self) -> None:
        if self._fh is not None:
            with contextlib.suppress(OSError):
                self._fh.close()
        self._fh = None
        self._ident = None
        self._buf = b""
        self._pos = 0
        self._head = None

    def _read_available(self, *, final: bool) -> list[tuple[tuple[int, int, int], str]]:
        assert self._fh is not None and self._ident is not None
        self._fh.seek(self._pos)
        data = self._fh.read(self.max_bytes_per_poll)
        start = self._pos - len(self._buf)
        self._pos += len(data)
        records, self._buf = self._split(self._ident, start, self._buf + data, final=final)
        return records

    def _split(
        self, ident: tuple[int, int], start: int, buf: bytes, *, final: bool
    ) -> tuple[list[tuple[tuple[int, int, int], str]], bytes]:
        """Complete lines of ``buf`` (which begins at byte ``start``) with their offsets, and the partial tail."""
        parts = buf.split(b"\n")
        tail = parts.pop()  # incomplete tail (b"" when data ended with a newline)
        if final and tail:
            parts.append(tail)
            tail = b""
        elif len(tail) > self.max_line_bytes:
            log.warning("%s: line longer than %d bytes, emitting truncated", self.path, self.max_line_bytes)
            parts.append(tail[: self.max_line_bytes])
            tail = b""
        records: list[tuple[tuple[int, int, int], str]] = []
        offset = start
        for p in parts:
            records.append(((ident[0], ident[1], offset), self._decode(p)))
            offset += len(p) + 1
        return records, tail

    @staticmethod
    def _decode(chunk: bytes) -> str:
        return chunk.decode("utf-8", errors="replace").rstrip("\r")


class LineParser:
    """Turns one log line into zero or more events. Stateless parsers only implement :meth:`parse`."""

    name = "lines"

    def parse(self, line: str) -> list[Event]:  # pragma: no cover - interface
        raise NotImplementedError

    def wants_header(self, line: str) -> bool:
        """True when ``line`` cannot be parsed without the file header (read via ``read_head``)."""
        return False

    def feed_header(self, lines: list[str]) -> None:
        return None


class LogSource:
    """A tailed file plus the parser for its format.

    Audit #131: what the parser could not read is counted (``errors`` = parser exceptions, ``parser.ctx.stats``
    = unparseable lines / timestamps) and :meth:`health_event` turns new counts into a warning and an
    ``agent.health`` event — at once for the first problem, then at most every ``report_seconds``.
    """

    def __init__(
        self,
        tailer: FileTailer,
        parser: LineParser,
        *,
        report_seconds: float = HEALTH_REPORT_SECONDS,
        stats_seconds: float = 0.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.tailer = tailer
        self.parser = parser
        self.lines = 0
        self.errors = 0
        self.report_seconds = report_seconds
        self.stats_seconds = stats_seconds  # 0 = no periodic stats event
        self._next_stats = 0.0
        self._last_stats_lines = 0
        self._clock = clock
        self._next_report = 0.0
        self._reported = ParseStats()
        self._reported_errors = 0
        self._reported_dropped = 0

    @property
    def name(self) -> str:
        return f"{self.parser.name}:{self.tailer.path}"

    def poll_sync(self) -> list[Event]:
        events: list[Event] = []
        ctx = self.ctx
        sensor = ctx.sensor_id if ctx else ""
        for (dev, ino, offset), line in self.tailer.read_records():
            if not line.strip():
                continue
            self.lines += 1
            try:
                if self.parser.wants_header(line):
                    self.parser.feed_header(self.tailer.read_head())
                parsed = self.parser.parse(line)
            except Exception:
                self.errors += 1
                log.debug("failed to parse line from %s", self.name, exc_info=True)
                continue
            # Audit #122: the same line always gets the same id, so a line re-sent after a restart (positions are
            # saved only after a successful send: at-least-once) is skipped by the server (#25). The line's content
            # is part of the key: after a copytruncate (same inode, offsets restart at 0) or an inode reused by a
            # rotation, a *different* line at the same position must not collide with one already stored.
            content = short_hash(line, 16)
            for i, e in enumerate(parsed):
                e.id = short_hash(f"{sensor}|{self.tailer.path}|{dev}|{ino}|{offset}|{content}|{i}", 32)
            events.extend(parsed)
        return events

    async def poll(self) -> list[Event]:
        return await asyncio.to_thread(self.poll_sync)

    @property
    def ctx(self) -> ParseContext | None:
        """The adapters keep their :class:`ParseContext` (with the per-source stats) in ``parser.ctx``."""
        ctx = getattr(self.parser, "ctx", None)
        return ctx if isinstance(ctx, ParseContext) else None

    @property
    def stats(self) -> ParseStats:
        ctx = self.ctx
        return ctx.stats if ctx is not None else ParseStats()

    def health_event(self) -> Event | None:
        """An ``agent.health`` event when new problems were counted since the last report (else None)."""
        current, errors = self.stats.snapshot(), self.errors
        delta, new_errors = current.minus(self._reported), errors - self._reported_errors
        dropped = self.tailer.dropped_bytes - self._reported_dropped
        if not delta.any() and new_errors <= 0 and dropped <= 0:
            return None
        now = self._clock()
        if now < self._next_report:
            return None  # keep counting; reported together at the next slot
        self._next_report = now + self.report_seconds
        self._reported, self._reported_errors = current, errors
        self._reported_dropped += max(0, dropped)
        hints: list[str] = []
        if dropped > 0:
            hints.append(
                f"{dropped} byte(s) never read: the file was truncated in place (copytruncate) first"
            )
        if delta.unparsed:
            hints.append(f"{delta.unparsed} line(s) not in the expected format")
        if new_errors > 0:
            hints.append(f"{new_errors} line(s) made the parser fail")
        if delta.bad_time:
            hints.append(f"{delta.bad_time} timestamp(s) not understood (collection time used)")
        if delta.naive_time:
            hints.append(
                f"{delta.naive_time} timestamp(s) without UTC offset read as UTC (set agent.log_timezone)"
            )
        if delta.recovered:
            hints.append(f"{delta.recovered} nginx escape=default line(s) decoded (set escape=json)")
        message = f"{self.name}: " + "; ".join(hints)
        ctx = self.ctx
        if delta.unparsed or delta.bad_time or new_errors > 0 or dropped > 0:
            log.warning("log source %s", message)
        else:
            log.info("log source %s", message)
        return Event(
            timestamp=utcnow(),
            kind=EventKind.CUSTOM,
            dataset=HEALTH_DATASET,
            sensor_id=ctx.sensor_id if ctx else None,
            host=ctx.host if ctx else None,
            message=message[:1000],
            labels={
                "health.type": "parse",
                "health.source": self.name[:512],
                "health.parser": self.parser.name,
                "health.unparsed": str(delta.unparsed + max(new_errors, 0)),
                "health.bad_time": str(delta.bad_time),
                "health.naive_time": str(delta.naive_time),
                "health.recovered": str(delta.recovered),
                "health.lines": str(self.lines),
                "health.dropped_bytes": str(max(0, dropped)),
            },
        )

    def stats_event(self) -> Event | None:
        """Periodic ``agent.health`` event (``health.type=stats``) with this source's totals and lag (#196).

        Cumulative values since the agent started carry a ``_total`` suffix on purpose: ``sensor.log_parse_failures``
        reads ``health.unparsed`` / ``health.bad_time`` / ``health.dropped_bytes`` of *parse* reports as new
        problems, and these are not. ``health.lag_bytes`` = file size minus the offset after the last line read.
        """
        if self.stats_seconds <= 0:
            return None
        now = self._clock()
        if now < self._next_stats:
            return None
        window = (
            self.stats_seconds if self._next_stats == 0.0 else now - (self._next_stats - self.stats_seconds)
        )
        self._next_stats = now + self.stats_seconds
        stats = self.stats
        lag, size = self.tailer.lag_bytes(), self.tailer.size_bytes()
        ctx = self.ctx
        recent = self.lines - self._last_stats_lines
        self._last_stats_lines = self.lines
        return Event(
            timestamp=utcnow(),
            kind=EventKind.CUSTOM,
            dataset=HEALTH_DATASET,
            sensor_id=ctx.sensor_id if ctx else None,
            host=ctx.host if ctx else None,
            message=f"{self.name}: {self.lines} line(s), lag {lag} byte(s)"[:1000],
            labels={
                "health.type": "stats",
                "health.source": self.name[:512],
                "health.parser": self.parser.name,
                "health.lines": str(self.lines),
                "health.lines_window": str(recent),
                "health.window_seconds": str(round(window)),
                "health.errors_total": str(self.errors),
                "health.unparsed_total": str(stats.unparsed),
                "health.bad_time_total": str(stats.bad_time),
                "health.dropped_bytes_total": str(self.tailer.dropped_bytes),
                "health.lag_bytes": str(lag),
                "health.size_bytes": str(size),
                "health.rotations": str(self.tailer.rotations),
                "health.truncations": str(self.tailer.truncations),
            },
        )

    def startup_event(self, a: _positions.ResumeAssessment) -> Event:
        """``agent.health`` event (``health.type=startup``): what was left unread since the previous stop (#200)."""
        ctx = self.ctx
        lost_unknown = a.missed_bytes is None and a.state in ("rotated", "truncated", "missing")
        parts = [f"{a.unread_bytes} byte(s) to read"]
        if a.skipped_bytes:
            parts.append(f"{a.skipped_bytes} byte(s) of existing content skipped (log_start_at: end)")
        if a.missed_bytes:
            parts.append(
                f"at least {a.missed_bytes} byte(s) could not be read (file {a.state} while stopped)"
            )
        elif lost_unknown:
            parts.append(f"file {a.state} while stopped; bytes lost unknown")
        message = f"{self.name}: " + "; ".join(parts)
        if a.missed_bytes or lost_unknown:
            log.warning("log source %s", message)
        else:
            log.info("log source %s", message)
        labels = {
            "health.type": "startup",
            "health.source": self.name[:512],
            "health.parser": self.parser.name,
            "health.resume_state": a.state,
            "health.unread_bytes": str(a.unread_bytes),
            "health.skipped_bytes": str(a.skipped_bytes),
            "health.missed_known": "false" if a.missed_bytes is None else "true",
            "health.missed_bytes": str(a.missed_bytes or 0),
        }
        if a.rotated_path is not None:
            labels["health.rotated_path"] = a.rotated_path[:512]
            labels["health.rotated_unread_bytes"] = str(a.rotated_unread_bytes or 0)
        return Event(
            timestamp=utcnow(),
            kind=EventKind.CUSTOM,
            dataset=HEALTH_DATASET,
            sensor_id=ctx.sensor_id if ctx else None,
            host=ctx.host if ctx else None,
            message=message[:1000],
            labels=labels,
        )

    def close(self) -> None:
        self.tailer.close()
