"""Base images are pinned by tag@digest everywhere (audits #104 #82), also when a build arg makes them replaceable.

``FROM ${PYTHON_IMAGE}`` is fine as long as the ARG's default is pinned; the lab victim must use the same Python
base as the server so a mirror / CA-trusting base given once works for both.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
DOCKERFILES = [ROOT / "deploy" / "Dockerfile", ROOT / "lab" / "victim" / "Dockerfile"]
PINNED = re.compile(r"^[\w.\-/:]+:[\w.\-]+@sha256:[0-9a-f]{64}$")


def _args(text: str) -> dict[str, str]:
    return dict(re.findall(r"^ARG (\w+)=(\S+)$", text, flags=re.M))


def test_every_base_image_is_pinned_by_digest() -> None:
    for path in DOCKERFILES:
        text = path.read_text(encoding="utf-8")
        args = _args(text)
        for ref in re.findall(r"^FROM (\S+)", text, flags=re.M):
            m = re.fullmatch(r"\$\{(\w+)\}", ref)
            image = args.get(m.group(1), "") if m else ref
            assert PINNED.match(image), f"{path.relative_to(ROOT)}: FROM {ref} -> {image!r} is not tag@sha256"


def test_lab_victim_uses_the_servers_python_base() -> None:
    server = _args((ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8"))["PYTHON_IMAGE"]
    victim = _args((ROOT / "lab" / "victim" / "Dockerfile").read_text(encoding="utf-8"))["PYTHON_IMAGE"]
    assert victim == server
