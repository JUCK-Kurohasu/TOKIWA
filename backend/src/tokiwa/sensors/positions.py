"""Saved read positions of the agent's log sources (audit #122).

``{path: [dev, ino, offset]}`` in a JSON file, written atomically (temp file + ``os.replace``, mode 600) and only
after the events read so far were delivered: a crash re-sends at most what was in flight (at-least-once; the
server skips the repeated event ids). A file that cannot be read or written only costs the restart behaviour.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
from pathlib import Path

from tokiwa.config import AgentSettings, get_settings

log = logging.getLogger(__name__)

Position = tuple[int, int, int]


def positions_path(cfg: AgentSettings, sensor_id: str) -> Path | None:
    if not cfg.persist_positions:
        return None
    if cfg.positions_file is not None:
        return cfg.positions_file
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", sensor_id)[:64] or "agent"
    return Path(get_settings().server.data_dir) / f"agent-positions-{safe}.json"


def load(path: Path | None) -> dict[str, Position]:
    if path is None or not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return {
            str(k): (int(v[0]), int(v[1]), int(v[2]))
            for k, v in raw.items()
            if isinstance(v, list) and len(v) == 3
        }
    except (OSError, ValueError, TypeError) as exc:
        log.warning("agent positions %s unusable (%s); logs start per log_start_at", path, type(exc).__name__)
        return {}


def save(path: Path | None, positions: dict[str, Position]) -> None:
    if path is None:
        return
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({k: list(v) for k, v in positions.items()}, fh)
        os.replace(tmp, path)
    except OSError as exc:
        log.warning("could not save agent positions to %s (%s)", path, exc)
        with contextlib.suppress(OSError):
            tmp.unlink()
