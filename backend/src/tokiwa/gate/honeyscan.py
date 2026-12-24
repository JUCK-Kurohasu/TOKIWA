"""Find the policy's honey values in the *raw* request, before redaction (audit #29, ADR-0010 S2).

``Authorization: Bearer <value>``, ``Cookie``, ``X-API-Key``, ``?api_key=<value>`` and Basic credentials are masked when the
event is built, so the server's ``deception.trip`` never sees a decoy value used the natural way. The Gate serves the
values, so it can look: every raw header line (also those past the captured 64), the query (raw and URL-decoded), the
captured body head and tail. A hit becomes a label naming the asset, the slot and where it was found - never the value
(:mod:`tokiwa.deception.honey_label`).

Bounded work: one case-insensitive regular expression built once per policy (a trie, so a position costs a character
compare, not one test per value), and every text is cut to a fixed size before it is searched.
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import unquote_plus

from tokiwa.deception.honey_label import HoneyHit, safe_name
from tokiwa.deception.tokens import MIN_TOKEN_LEN
from tokiwa.schemas.honey import HoneyRef

log = logging.getLogger(__name__)

MAX_REFS = 2000  # values per policy (a handful of assets x 7 slots in practice)
MAX_HEADER_LINES = 512
MAX_HEADER_CHARS = 8192  # one header line
MAX_HEADERS_TOTAL = 64 * 1024
MAX_QUERY_CHARS = 16 * 1024
MAX_BODY_CHARS = 64 * 1024
MAX_QUERY_PAIRS = 512
MAX_BASIC_CHARS = 4096


def _trie_regex(words: list[str]) -> str:
    """Regular expression for a set of literals as a trie: a shared prefix is tested once, the longest match wins."""
    trie: dict[str, Any] = {}
    for w in words:
        node = trie
        for ch in w:
            node = node.setdefault(ch, {})
        node[""] = True

    def build(node: dict[str, Any]) -> str:
        ends = "" in node
        branches = []
        for ch, child in sorted((k, v) for k, v in node.items() if k):
            s = ch
            while len(child) == 1 and "" not in child:  # a chain with no branch: one literal
                ((c2, child),) = child.items()
                s += c2
            branches.append(re.escape(s) + build(child))
        if not branches:
            return ""
        body = branches[0] if len(branches) == 1 else "(?:" + "|".join(branches) + ")"
        return f"(?:{body})?" if ends else body

    return build(trie)


class HoneyScanner:
    """The values of one installed policy, compiled. An empty scanner (no refs) is falsy and does nothing."""

    def __init__(self, refs: Iterable[HoneyRef] = ()) -> None:
        self._by_value: dict[str, list[tuple[str, str]]] = {}
        for r in list(refs)[:MAX_REFS]:
            if (
                r.value is None or len(r.value) < MIN_TOKEN_LEN
            ):  # derive mode without a usable key: nothing to look for
                continue
            self._by_value.setdefault(r.value.casefold(), []).append((r.asset_id, r.slot))
        self._pattern = (
            re.compile(_trie_regex(sorted(self._by_value)), re.IGNORECASE) if self._by_value else None
        )

    def __bool__(self) -> bool:
        return self._pattern is not None

    def __len__(self) -> int:
        return len(self._by_value)

    def find(self, text: str) -> set[tuple[str, str]]:
        """``(asset id, slot)`` of every value in ``text``, also in its URL-decoded and backslash-free forms (#30)."""
        out: set[tuple[str, str]] = set()
        if self._pattern is None or not text:
            return out
        variants = [text]
        if "%" in text or "+" in text:
            variants.append(unquote_plus(text))
        if "\\" in text:
            variants.append(text.replace("\\", ""))  # markdownify escapes "_" as "\_" (#30)
        for v in variants:
            for m in self._pattern.finditer(v):
                out.update(self._by_value.get(m.group(0).casefold(), ()))
        return out

    def holds(self, headers: list[tuple[bytes, bytes]], name: str, asset_id: str, slot: str) -> bool:
        """Does a request header ``name`` carry the asset's value of ``slot``? (:class:`tokiwa.schemas.honey.DecoyChallenge`)"""
        key = name.lower().encode("latin-1", errors="replace")
        lines = [v for k, v in headers[:MAX_HEADER_LINES] if k.lower() == key]
        return any((asset_id, slot) in self.find(v[:MAX_HEADER_CHARS].decode("latin-1")) for v in lines)

    def _name(self, raw: str) -> str:
        """A header / parameter name for the label; a name that itself holds a honey value is not echoed."""
        return "_" if self.find(raw) else safe_name(raw)

    def scan(
        self,
        headers: list[tuple[bytes, bytes]],
        query: str | None,
        body: str | None,
        tail: str | None = None,
    ) -> list[HoneyHit]:
        hits: list[HoneyHit] = []
        if self._pattern is None:
            return hits
        budget = MAX_HEADERS_TOTAL
        for raw_name, raw_value in headers[:MAX_HEADER_LINES]:
            if budget <= 0:
                break
            value = raw_value[:MAX_HEADER_CHARS].decode("latin-1")
            budget -= len(value)
            found = self.find(value)
            stripped = value.lstrip()
            if stripped[:6].lower() == "basic ":  # base64 of "user:password" (RFC 7617)
                found |= self.find(_basic_credentials(stripped[6:]))
            if found:
                where = f"header:{self._name(raw_name.decode('latin-1').lower())}"
                hits += [HoneyHit(a, s, where) for a, s in sorted(found)]
        if query:
            hits += self._scan_query(query[:MAX_QUERY_CHARS])
        for text in (body, tail):
            if text:
                hits += [HoneyHit(a, s, "body") for a, s in sorted(self.find(text[:MAX_BODY_CHARS]))]
        return list(dict.fromkeys(hits))

    def _scan_query(self, query: str) -> list[HoneyHit]:
        found = self.find(query)
        if not found:
            return []
        hits: list[HoneyHit] = []
        placed: set[tuple[str, str]] = set()
        for pair in query.split("&")[:MAX_QUERY_PAIRS]:
            in_pair = self.find(pair)
            if not in_pair:
                continue
            name = unquote_plus(pair.split("=", 1)[0])[:200]
            where = f"query:{self._name(name)}"
            hits += [HoneyHit(a, s, where) for a, s in sorted(in_pair)]
            placed |= in_pair
        hits += [HoneyHit(a, s, "query") for a, s in sorted(found - placed)]
        return hits


def _basic_credentials(token: str) -> str:
    """The decoded ``user:password`` of a Basic credential ('' when it is not valid base64)."""
    t = "".join(token.split())[:MAX_BASIC_CHARS]
    try:
        return base64.b64decode(t + "=" * (-len(t) % 4), validate=False).decode("latin-1")
    except (binascii.Error, ValueError):
        return ""
