"""Finding and replacing a subject (IP address, network, session id) inside free text and JSON (#236).

Used by ``tokiwa data purge|export`` for the places where the subject is not a column of its own: incident / alert
titles and summaries, LLM analysis (triage JSON), Copilot messages, the access log's filters. Structured fields lose
the entry; free text gets the subject replaced by ``[purged]`` so the rest of the sentence stays readable.

How an address is found (bounded on purpose, no catastrophic backtracking):

1. ``_RUN`` takes maximal runs of ``[0-9A-Fa-f:.]`` (2..45 characters, i.e. no longer than any textual IPv6 address)
   that do not touch another letter / digit / underscore. Nothing in it is nested or unbounded, so the scan is linear.
2. Each run is parsed with :mod:`ipaddress`; a trailing / leading ``.`` or ``:`` (end of a sentence, ``1.2.3.4:``)
   is stripped once. If that still does not parse, dotted quads inside the run are tried (``1.2.3.4:8080``,
   ``host:1.2.3.4``).
3. A parsed address matches when it equals the subject IP (IPv4-mapped IPv6 and compressed / expanded IPv6 spellings
   are the same address) or lies inside the subject network. ``10.0.0.1`` never matches ``10.0.0.10``: the run is
   the whole token, the comparison is on parsed values, not on a substring.

A session id is an exact token match (not preceded or followed by a word character or ``-``).

Limits (documented, not hidden): an address written in another notation (hex ``0xC6336401``, decimal integer, octal /
leading-zero octets, URL-encoded, split across lines, inside base64 / compressed data) is not found; an IPv6 zone id
(``fe80::1%eth0``) is not part of the match, so ``%eth0`` stays; a field longer than ``MAX_SEGMENT`` characters is
scanned in segments (cut at whitespace when there is any near the cut, otherwise hard), so a token that straddles a
hard cut escapes. A *different* spelling of the *session id* is not looked for at all.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from tokiwa.data_subject import IPAddr, IPNet, unmap_ip

REPLACEMENT = "[purged]"
MAX_SEGMENT = 200_000  # characters per regex pass: bounds the work of one call, never skips text
_CUT_WINDOW = 256  # look this far back from a hard cut for whitespace

_RUN = re.compile(r"(?<![0-9A-Za-z_])[0-9A-Fa-f:.]{2,45}(?![0-9A-Za-z_])")
_QUAD = re.compile(r"(?<![0-9A-Za-z_.])\d{1,3}(?:\.\d{1,3}){3}(?![0-9A-Za-z_]|\.\d)")


def _segments(text: str) -> Iterator[str]:
    """Pieces of at most ``MAX_SEGMENT`` characters that together are the whole text."""
    n = len(text)
    start = 0
    while start < n:
        end = min(n, start + MAX_SEGMENT)
        if end < n:
            window = text.rfind(" ", max(start, end - _CUT_WINDOW), end)
            if window == -1:
                window = text.rfind("\n", max(start, end - _CUT_WINDOW), end)
            if window > start:
                end = window + 1
        yield text[start:end]
        start = end


@dataclass(frozen=True)
class SubjectMatcher:
    """What to look for: an IP, a network and / or a session id (any one that is given counts as a hit)."""

    ip: IPAddr | None = None
    net: IPNet | None = None
    session_id: str | None = None

    @property
    def active(self) -> bool:
        return self.ip is not None or self.net is not None or bool(self.session_id)

    def ip_matches(self, candidate: IPAddr) -> bool:
        candidate = unmap_ip(candidate)
        if self.ip is not None and candidate == self.ip:
            return True
        return self.net is not None and candidate.version == self.net.version and candidate in self.net

    def _ip_hit(self, token: str) -> bool:
        try:
            return self.ip_matches(ipaddress.ip_address(token))
        except ValueError:
            return False

    def _spans(self, text: str) -> list[tuple[int, int]]:
        """(start, end) of every subject occurrence in ``text`` (a piece of at most ``MAX_SEGMENT`` characters)."""
        spans: list[tuple[int, int]] = []
        if self.ip is not None or self.net is not None:
            for m in _RUN.finditer(text):
                run = m.group()
                if "." not in run and ":" not in run:
                    continue
                start = m.start()
                if self._ip_hit(run):
                    spans.append((start, m.end()))
                    continue
                stripped = run.strip(".:")
                if stripped and stripped != run:
                    offset = run.index(stripped)
                    if self._ip_hit(stripped):
                        spans.append((start + offset, start + offset + len(stripped)))
                        continue
                for q in _QUAD.finditer(run):
                    if self._ip_hit(q.group()):
                        spans.append((start + q.start(), start + q.end()))
        if self.session_id:
            pattern = r"(?<![\w-])" + re.escape(self.session_id) + r"(?![\w-])"
            spans.extend((m.start(), m.end()) for m in re.finditer(pattern, text))
        return sorted(set(spans))

    def count_text(self, text: str | None) -> int:
        if not text or not self.active:
            return 0
        return sum(len(self._spans(seg)) for seg in _segments(text))

    def scrub_text(self, text: str, max_len: int | None = None) -> tuple[str, int]:
        """``text`` with every occurrence replaced by ``[purged]`` and the number of replacements."""
        if not text or not self.active:
            return text, 0
        out: list[str] = []
        total = 0
        for seg in _segments(text):
            spans = self._spans(seg)
            total += len(spans)
            if not spans:
                out.append(seg)
                continue
            pos = 0
            for start, end in spans:
                if start < pos:  # overlapping spans (an address inside a larger hit): keep the first
                    continue
                out.append(seg[pos:start])
                out.append(REPLACEMENT)
                pos = end
            out.append(seg[pos:])
        if total == 0:
            return text, 0
        result = "".join(out)
        return (result[:max_len] if max_len is not None else result), total

    def scrub_json(self, value: Any) -> tuple[Any, int]:
        """Every string leaf scrubbed (dict keys are field names and stay). Returns the *same* object when nothing
        changed, a new one otherwise (so a caller can assign it to a JSON column and SQLAlchemy sees the change)."""
        if isinstance(value, str):
            return self.scrub_text(value)
        if isinstance(value, list):
            items = [self.scrub_json(v) for v in value]
            n = sum(c for _, c in items)
            return ([v for v, _ in items], n) if n else (value, 0)
        if isinstance(value, dict):
            entries = {k: self.scrub_json(v) for k, v in value.items()}
            n = sum(c for _, c in entries.values())
            return ({k: v for k, (v, _) in entries.items()}, n) if n else (value, 0)
        return value, 0

    def scrub_entries(self, value: Any) -> tuple[Any, int]:
        """Like :meth:`scrub_json` for a list (``source_ips``) or dict (``entities``) of short values: an entry that
        *is* the subject is removed instead of becoming ``[purged]``; text that merely contains it is replaced."""
        if isinstance(value, list):
            kept: list[Any] = []
            n = 0
            for item in value:
                new, c = self.scrub_json(item)
                n += c
                if c and isinstance(new, str) and new.strip() == REPLACEMENT:
                    continue
                kept.append(new)
            return (kept, n) if n else (value, 0)
        if isinstance(value, dict):
            out: dict[Any, Any] = {}
            n = 0
            for k, item in value.items():
                new, c = self.scrub_json(item)
                n += c
                if c and isinstance(new, str) and new.strip() == REPLACEMENT:
                    continue
                out[k] = new
            return (out, n) if n else (value, 0)
        return self.scrub_json(value)
