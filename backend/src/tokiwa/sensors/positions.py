"""Saved read positions of the agent's log sources (audit #122, #196, #200).

``{path: [dev, ino, offset]}`` in a JSON file, written atomically (temp file + ``os.replace``, mode 600) and only
after the events read so far were delivered: a crash re-sends at most what was in flight (at-least-once; the
server skips the repeated event ids). A file that cannot be read or written only costs the restart behaviour.

Format 2 (audit #196 / #200) appends ``[size, head_len, head_hash]`` to an entry: the file size when the position was
last seen, and a hash of the file's first bytes. The hash lets a restart notice a copytruncate that regrew past the
saved offset; the size lets it say how many bytes could not be read when the file was rotated away while the agent
was stopped. :func:`load` still returns plain ``(dev, ino, offset)`` tuples and reads both formats (an entry of
any other length is ignored); :func:`load_checkpoints` returns everything. An older agent reading a format-2 file
ignores those entries and starts per ``log_start_at`` (the documented fail-soft behaviour).

:func:`assess` compares a saved position with the file as it is now: what the restarted agent still has to read and
what it can no longer read (rotated away / truncated while it was stopped).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from tokiwa.config import AgentSettings, get_settings

log = logging.getLogger(__name__)

Position = tuple[int, int, int]
HEAD_BYTES = (
    4096  # Zeek TSV files start with identical ``#separator`` lines; the ``#open`` time is further down
)
MAX_SIBLINGS = 500  # directory entries examined when looking for a rotated-away file


def head_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:32]


@dataclass(frozen=True)
class Checkpoint:
    """A saved position plus what is needed to judge it later (all optional for format-1 entries)."""

    dev: int
    ino: int
    offset: int
    size: int | None = None  # file size at the time (a lower bound of what existed when the agent stopped)
    head_len: int = 0
    head_hash: str = ""

    @property
    def position(self) -> Position:
        return (self.dev, self.ino, self.offset)

    def as_list(self) -> list[int | str]:
        if self.size is None:
            return [self.dev, self.ino, self.offset]
        return [self.dev, self.ino, self.offset, self.size, self.head_len, self.head_hash]


def positions_path(cfg: AgentSettings, sensor_id: str) -> Path | None:
    if not cfg.persist_positions:
        return None
    if cfg.positions_file is not None:
        return cfg.positions_file
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", sensor_id)[:64] or "agent"
    return Path(get_settings().server.data_dir) / f"agent-positions-{safe}.json"


def _entry(v: object) -> Checkpoint | None:
    if not isinstance(v, list):
        return None
    if len(v) == 3:
        return Checkpoint(int(v[0]), int(v[1]), int(v[2]))
    if len(v) == 6:
        return Checkpoint(int(v[0]), int(v[1]), int(v[2]), int(v[3]), max(0, int(v[4])), str(v[5])[:64])
    return None


def load_checkpoints(path: Path | None) -> dict[str, Checkpoint]:
    if path is None or not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        out: dict[str, Checkpoint] = {}
        for k, v in raw.items():
            ck = _entry(v)
            if ck is not None:
                out[str(k)] = ck
        return out
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        log.warning("agent positions %s unusable (%s); logs start per log_start_at", path, type(exc).__name__)
        return {}


def load(path: Path | None) -> dict[str, Position]:
    return {k: ck.position for k, ck in load_checkpoints(path).items()}


def save(path: Path | None, positions: dict[str, Position] | dict[str, Checkpoint]) -> None:
    if path is None:
        return
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            doc = {k: (v.as_list() if isinstance(v, Checkpoint) else list(v)) for k, v in positions.items()}
            json.dump(doc, fh)
        os.replace(tmp, path)
    except OSError as exc:
        log.warning("could not save agent positions to %s (%s)", path, exc)
        with contextlib.suppress(OSError):
            tmp.unlink()


# -- what is left to read after a restart (#200) ---------------------------------------------------------
ResumeState = Literal["new", "same", "rotated", "truncated", "missing"]


@dataclass(frozen=True)
class ResumeAssessment:
    """The agent's backlog on one log source at startup.

    ``unread_bytes``: what the agent will read from the file as it is now. ``missed_bytes``: bytes it can no longer
    read because the file was rotated away or rewritten while it was stopped (0 = none; None = it cannot tell: the
    position was saved without a size, or the rotated file is gone and nothing was known to be unread). The estimate is a lower bound: the writer may
    have appended more between the last save and the stop. ``rotated_path`` / ``rotated_unread_bytes``: the old
    file, when a sibling of the log still has the saved identity (e.g. ``access.log.1``); the restarted agent does
    not read it.
    """

    state: ResumeState
    unread_bytes: int = 0
    missed_bytes: int | None = 0
    skipped_bytes: int = 0  # existing content ignored on purpose (log_start_at: end, no saved position)
    rotated_path: str | None = None
    rotated_unread_bytes: int | None = None


def _read_head(path: Path, n: int) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(n)
    except OSError:
        return b""


def _find_rotated(path: Path, dev: int, ino: int) -> tuple[Path, int] | None:
    """A sibling of ``path`` (same directory, name starts with its name) that still is the saved file."""
    try:
        with os.scandir(path.parent) as it:
            for i, entry in enumerate(it):
                if i >= MAX_SIBLINGS:
                    break
                if entry.name == path.name or not entry.name.startswith(path.name):
                    continue
                try:
                    st = entry.stat()
                except OSError:
                    continue
                if (st.st_dev, st.st_ino) == (dev, ino):
                    return Path(entry.path), st.st_size
    except OSError:
        return None
    return None


def assess(path: Path, saved: Checkpoint | None, *, start_at: str = "end") -> ResumeAssessment:
    """Blocking (stat / small reads / one directory scan): run it in a thread."""
    try:
        st = os.stat(path)
    except OSError:
        st = None
    if saved is None:
        if st is None:
            return ResumeAssessment("new")
        if start_at == "beginning":
            return ResumeAssessment("new", unread_bytes=st.st_size)
        return ResumeAssessment("new", skipped_bytes=st.st_size)
    lower_bound = max(0, saved.size - saved.offset) if saved.size is not None else None
    if st is not None and (st.st_dev, st.st_ino) == (saved.dev, saved.ino):
        head_ok = True
        if saved.head_len > 0:
            head = _read_head(path, saved.head_len)
            head_ok = len(head) == saved.head_len and head_hash(head) == saved.head_hash
        if st.st_size >= saved.offset and head_ok:
            return ResumeAssessment("same", unread_bytes=st.st_size - saved.offset)
        return ResumeAssessment("truncated", unread_bytes=st.st_size, missed_bytes=lower_bound or None)
    found = _find_rotated(path, saved.dev, saved.ino)
    rotated_unread = max(0, found[1] - saved.offset) if found is not None else None
    missed = rotated_unread if rotated_unread is not None else (lower_bound or None)
    return ResumeAssessment(
        "rotated" if st is not None else "missing",
        unread_bytes=st.st_size if st is not None else 0,
        missed_bytes=missed,
        rotated_path=str(found[0]) if found is not None else None,
        rotated_unread_bytes=rotated_unread,
    )
