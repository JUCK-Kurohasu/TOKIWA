"""Look at, and clean up, Gate spool directories without opening them for writing (issue #245, options B and D).

Why this exists: the spool (:mod:`tokiwa.gate.spool`) keeps already-redacted events as **plaintext** JSON Lines on
disk. Three things can go wrong around it, none of which the spool itself notices:

- the directory is readable by other local users (created by another tool / restored from a backup / ``umask``),
- the disk is smaller than the cap, so the filesystem fills up before the spool's own size limit does,
- directories of earlier runs stay behind (``sensor_id`` changed, Gate removed while events were still queued) and
  nobody remembers that they hold request data.

This module only *reads* (``stat`` / ``readdir`` and, for the line counts, the files themselves) and, for
:func:`purge`, deletes files that match the spool's own segment names. It never prints or logs event contents: the
only things that leave a file are its size, its line count and the timestamp of its first event.

Not covered (stays open, issue #245 option C): encrypting the segments at rest.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import shutil
import stat
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from tokiwa.gate.spool import NOTABLE, SEGMENT_RE

log = logging.getLogger(__name__)

DIR_PREFIX = "gate-spool-"
# Below this much free space the Gate warns even when the cap would fit (a small edge machine whose root
# filesystem is shared with the OS: a full disk breaks far more than the spool).
LOW_DISK_FLOOR_BYTES = 64 * 1024 * 1024
# A segment this old was not just written during a short outage: either the server has been unreachable for a week
# or nobody is running a Gate for this directory any more.
STALE_AFTER = timedelta(days=7)
_PROBE = ".probe"  # Spool.open() proves writability with this file; a crash can leave it behind


# --------------------------------------------------------------------------------------------- paths
def resolve_spool_dir(sensor_id: str, spool_dir: Path | None, data_dir: Path) -> Path:
    """Where this sensor's spool lives: the explicit setting, else ``<data_dir>/gate-spool-<safe sensor id>``."""
    if spool_dir is not None:
        return spool_dir
    safe_id = re.sub(r"[^A-Za-z0-9_.-]", "_", sensor_id)[:64] or "gate"
    return data_dir / f"{DIR_PREFIX}{safe_id}"


# --------------------------------------------------------------------------------------------- scanning
@dataclass
class SegmentInfo:
    name: str
    size: int
    lines: int  # every line, torn ones included (as Spool.open() counts them)
    notable: int
    mtime: datetime
    secure: bool  # no permission bit for group / other


@dataclass
class DirInfo:
    path: Path
    exists: bool = False
    is_dir: bool = False
    mode: int | None = None  # permission bits (0o700 ...)
    uid: int | None = None
    segments: list[SegmentInfo] = field(default_factory=list)
    foreign_files: list[str] = field(
        default_factory=list
    )  # in the directory but not spool segments (names only)
    foreign_bytes: int = 0
    oldest_event: datetime | None = None
    oldest_from: str | None = (
        None  # "event" (timestamp of the first line) or "mtime" (file modification time)
    )
    error: str | None = None

    @property
    def events(self) -> int:
        return sum(s.lines for s in self.segments)

    @property
    def bytes(self) -> int:
        return sum(s.size for s in self.segments)

    @property
    def newest_mtime(self) -> datetime | None:
        return max((s.mtime for s in self.segments), default=None)

    @property
    def insecure_segments(self) -> int:
        return sum(1 for s in self.segments if not s.secure)


def _first_timestamp(path: Path) -> datetime | None:
    """Timestamp of the first parseable event of a segment. Only the timestamp is taken; nothing else is kept."""
    try:
        with path.open("rb") as f:
            for raw in f:
                if raw[:2] not in (b"P\t", NOTABLE):
                    continue
                try:
                    stamp = json.loads(raw[2:]).get("timestamp")
                    if isinstance(stamp, str):
                        parsed = datetime.fromisoformat(stamp)
                        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
                except (ValueError, AttributeError):
                    continue
    except OSError:
        return None
    return None


def scan_dir(path: Path, *, with_lines: bool = True) -> DirInfo:
    """Inventory one spool directory (follows ``path`` itself when it is a symlink, never the files inside).

    ``with_lines=False`` skips reading the segments (start-up: no I/O proportional to the spool size); ``lines`` then
    stays 0 and only sizes / times are filled.
    """
    info = DirInfo(path)
    try:
        st = path.stat()
    except FileNotFoundError:
        return info
    except OSError as exc:
        info.exists = True
        info.error = type(exc).__name__
        return info
    info.exists = True
    info.is_dir = stat.S_ISDIR(st.st_mode)
    info.mode = stat.S_IMODE(st.st_mode)
    info.uid = st.st_uid
    if not info.is_dir:
        return info
    try:
        entries = sorted(path.iterdir())
    except OSError as exc:
        info.error = type(exc).__name__
        return info
    for entry in entries:
        try:
            est = entry.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(est.st_mode) or not SEGMENT_RE.match(entry.name):
            if entry.name != _PROBE:
                info.foreign_files.append(entry.name)
                info.foreign_bytes += est.st_size if stat.S_ISREG(est.st_mode) else 0
            continue
        lines = notable = 0
        if with_lines:
            try:
                with entry.open("rb") as f:
                    for line in f:
                        lines += 1
                        notable += line.startswith(NOTABLE)
            except OSError:
                pass
        info.segments.append(
            SegmentInfo(
                entry.name,
                est.st_size,
                lines,
                notable,
                datetime.fromtimestamp(est.st_mtime, UTC),
                secure=not (stat.S_IMODE(est.st_mode) & 0o077),
            )
        )
    if info.segments:
        first = info.segments[0]  # sorted by name = by sequence number
        stamp = _first_timestamp(path / first.name) if with_lines else None
        if stamp is not None:
            info.oldest_event, info.oldest_from = stamp, "event"
        else:
            info.oldest_event, info.oldest_from = min(s.mtime for s in info.segments), "mtime"
    return info


def find_leftovers(own: Path | None, search_dirs: list[Path], *, with_lines: bool = False) -> list[DirInfo]:
    """``gate-spool-*`` directories next to this Gate's own spool (other sensor ids, earlier runs).

    Symlinks are not followed: a link named like a spool must not make a status / purge command wander elsewhere.
    A directory listed here may also belong to *another running Gate* that shares the data directory.
    """
    own_resolved = _resolve(own) if own is not None else None
    seen: set[Path] = set()
    found: list[DirInfo] = []
    for base in search_dirs:
        try:
            names = sorted(os.listdir(base))
        except OSError:
            continue
        for name in names:
            if not name.startswith(DIR_PREFIX):
                continue
            cand = Path(base) / name
            try:
                if cand.is_symlink() or not cand.is_dir():
                    continue
            except OSError:
                continue
            resolved = _resolve(cand)
            if resolved == own_resolved or resolved in seen:
                continue
            seen.add(resolved)
            found.append(scan_dir(cand, with_lines=with_lines))
    return found


def _resolve(p: Path) -> Path:
    try:
        return p.resolve()
    except OSError:
        return p.absolute()


def free_bytes(path: Path) -> int | None:
    """Free space (for an unprivileged writer) on the filesystem that holds ``path`` or its nearest existing parent."""
    probe = path
    for _ in range(64):
        try:
            return shutil.disk_usage(probe).free
        except FileNotFoundError:
            if probe.parent == probe:
                return None
            probe = probe.parent
        except OSError:
            return None
    return None


# --------------------------------------------------------------------------------------------- start-up check
@dataclass
class Finding:
    code: str
    message: str


@dataclass
class SpoolCheck:
    """Result of the start-up inspection; :meth:`to_health` is the small form shown in ``/__tokiwa/health``."""

    enabled: bool
    directory: Path | None
    cap_bytes: int
    findings: list[Finding] = field(default_factory=list)
    own: DirInfo | None = None
    leftovers: list[DirInfo] = field(default_factory=list)
    free: int | None = None

    def to_health(self) -> dict[str, Any]:
        """Counts and codes only: no paths, no names (the endpoint is for operators, but keep it dull)."""
        out: dict[str, Any] = {
            "enabled": self.enabled,
            "warnings": [f.code for f in self.findings],
            "other_dirs": len(self.leftovers),
            "other_mb": round(sum(d.bytes for d in self.leftovers) / (1024 * 1024), 1),
        }
        if self.own is not None and self.own.exists:
            out["dir_mode"] = f"{self.own.mode:04o}" if self.own.mode is not None else None
            out["segments_at_start"] = len(self.own.segments)
            out["bytes_at_start"] = self.own.bytes
        if self.free is not None:
            out["free_mb"] = int(self.free // (1024 * 1024))
        return out


def _mib(n: int) -> str:
    return f"{n / (1024 * 1024):.1f} MiB"


def check_spool(
    directory: Path | None,
    cap_bytes: int,
    search_dirs: list[Path],
    *,
    euid: int | None = None,
    free: int | None = None,
    now: datetime | None = None,
) -> SpoolCheck:
    """Inspect the spool directory and its surroundings *before* the Gate opens (and tightens) it.

    ``directory`` is None when the spool is off; leftovers are still looked for (they hold data whether or not this
    run writes to disk). ``euid`` / ``free`` / ``now`` exist so tests can set them; they default to the real values.
    """
    euid = os.geteuid() if euid is None and hasattr(os, "geteuid") else euid
    now = now or datetime.now(UTC)
    check = SpoolCheck(enabled=directory is not None, directory=directory, cap_bytes=cap_bytes)
    add = check.findings.append
    if directory is not None:
        own = scan_dir(directory, with_lines=False)
        check.own = own
        if own.exists and not own.is_dir:
            add(Finding("not_a_directory", f"spool path {directory} exists but is not a directory"))
        if own.exists and own.is_dir:
            if euid is not None and own.uid is not None and own.uid != euid:
                add(
                    Finding(
                        "owner_mismatch",
                        f"spool directory {directory} is owned by uid {own.uid}, the Gate runs as uid {euid}: it "
                        "cannot tighten the permissions, and the owner can read the events (chown it, or remove it)",
                    )
                )
            if own.mode is not None and own.mode & 0o077:
                add(
                    Finding(
                        "dir_perm_open",
                        f"spool directory {directory} has mode {own.mode:04o}: group / other can enter it "
                        "(the events inside are plaintext). The Gate sets 0700 when it opens the spool; if it is "
                        "not the owner it cannot",
                    )
                )
            loose = own.insecure_segments
            if loose:
                add(
                    Finding(
                        "file_perm_open",
                        f"{loose} spool segment(s) in {directory} are readable by group / other "
                        "(the Gate sets 0600 when it opens the spool)",
                    )
                )
            old = [s for s in own.segments if now - s.mtime >= STALE_AFTER]
            if old:
                days = int((now - min(s.mtime for s in old)).total_seconds() // 86400)
                add(
                    Finding(
                        "stale_segments",
                        f"{len(old)} segment(s) in {directory} were last written {days}+ days ago "
                        f"({_mib(sum(s.size for s in old))}): left over from a long outage or an earlier run; "
                        "they are sent to the server first (see `tokiwa gate spool status`)",
                    )
                )
        check.free = free if free is not None else free_bytes(directory)
        if check.free is not None and cap_bytes > 0:
            held = own.bytes if own.exists and own.is_dir else 0
            room_needed = max(0, cap_bytes - held)  # what the spool may still grow by
            if check.free < room_needed:
                add(
                    Finding(
                        "low_disk",
                        f"free space under {directory} is {_mib(check.free)}, less than the {_mib(room_needed)} the "
                        f"spool may still grow to (cap {_mib(cap_bytes)}): the disk can fill up before the cap acts",
                    )
                )
            elif check.free < LOW_DISK_FLOOR_BYTES:
                add(
                    Finding(
                        "low_disk",
                        f"free space under {directory} is only {_mib(check.free)} "
                        f"(warning below {_mib(LOW_DISK_FLOOR_BYTES)})",
                    )
                )
    check.leftovers = find_leftovers(directory, search_dirs)
    if check.leftovers:
        total = sum(d.bytes for d in check.leftovers)
        segs = sum(len(d.segments) for d in check.leftovers)
        names = ", ".join(d.path.name for d in check.leftovers[:5])
        more = f" (+{len(check.leftovers) - 5} more)" if len(check.leftovers) > 5 else ""
        add(
            Finding(
                "other_spools",
                f"{len(check.leftovers)} other spool director(y/ies) ({segs} segment(s), {_mib(total)}): "
                f"{names}{more}. Plaintext request data from other sensor ids / earlier runs - or the spool of "
                "another Gate that shares this directory. `tokiwa gate spool status` lists them, "
                "`tokiwa gate spool purge` removes them",
            )
        )
    return check


def log_findings(check: SpoolCheck) -> None:
    for f in check.findings:
        log.warning("gate spool check [%s]: %s", f.code, f.message)


# --------------------------------------------------------------------------------------------- purge
@dataclass
class PurgeResult:
    directory: Path
    files: list[tuple[str, int]] = field(default_factory=list)  # (name, size) that match / were deleted
    deleted: int = 0
    kept: list[str] = field(default_factory=list)  # files that are not spool segments: never touched
    removed_dir: bool = False
    errors: list[str] = field(default_factory=list)


def purge(info: DirInfo, *, delete: bool) -> PurgeResult:
    """Delete the spool segments of ``info`` (only if ``delete``); with ``delete=False`` just say what would go.

    Only regular files named like a segment (``spool-<10 digits>.jsonl``) and a left-over ``.probe`` are removed, never
    anything else and never recursively; the directory itself is removed afterwards only when it is then empty.
    """
    res = PurgeResult(info.path, kept=list(info.foreign_files))
    if not (info.exists and info.is_dir):
        return res
    for seg in info.segments:
        res.files.append((seg.name, seg.size))
        if not delete:
            continue
        try:
            (info.path / seg.name).unlink()
            res.deleted += 1
        except FileNotFoundError:
            pass
        except OSError as exc:
            res.errors.append(f"{seg.name}: {type(exc).__name__}")
    if delete:
        with contextlib.suppress(OSError):
            (info.path / _PROBE).unlink()
        if not res.kept and not res.errors:
            try:
                info.path.rmdir()
                res.removed_dir = True
            except OSError as exc:
                res.errors.append(f"directory: {type(exc).__name__}")
    return res
