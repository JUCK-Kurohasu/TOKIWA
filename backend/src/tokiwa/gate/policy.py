"""Gate policy: compile the server's :class:`GatePolicy` into fast lookup structures and keep it fresh.

Fail-open / fail-static semantics (deliberate):

- Before the first successful fetch the gate enforces the policy it last saved (``gate.policy_cache_file``,
  audit #32), trimmed of entries whose expiry has passed and refused when older than
  ``gate.policy_cache_max_age_hours``; with no usable copy it enforces nothing (pure sensor + proxy). Without the
  copy, restarting the Gate while the server was unreachable silently unblocked every blocked attacker.
- When the server is unreachable or returns garbage, the *last known* policy stays in force. Blocks are TTL'd
  server-side, so a stale policy can only be as old as the outage; dropping it would silently unblock an
  active attacker the moment they DoS the TOKIWA server.
- ...but never past each entry's own expiry (``GatePolicy.entry_expires_at``, audit #64): an entry is lifted
  locally at ``receive time + (expires_at - generated_at)`` on the monotonic clock, so neither an outage nor a
  skewed Gate clock keeps a block alive longer than the server would.
- A policy is swapped only when ``version`` changes, so an unchanged policy keeps its compiled tables (and the
  rate-limiter state keyed by client IP is never reset by a refresh).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import os
import random
import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import unquote

import httpx
from pydantic import ValidationError

from tokiwa.config import ConfigError, GateSettings
from tokiwa.deception import minted
from tokiwa.gate import honey as honey_mod
from tokiwa.gate.honeyscan import HoneyScanner
from tokiwa.gate.htmlcheck import check_html, decoy_problem, safe_decoy_headers
from tokiwa.gate.mint import CanaryMinter, sanitize_mint
from tokiwa.gate.netmatch import IpTable
from tokiwa.gate.proxy import LEGACY_POSITIONS
from tokiwa.gate.tokens import TokenSource
from tokiwa.policy_signing import (
    ENVELOPE_MALFORMED,
    ENVELOPE_MISSING,
    ENVELOPE_REQUEST_HEADER,
    KEY_ID_HEADER,
    SIGNATURE_HEADER,
    Bundle,
    MLDSAUnavailable,
    PinnedKey,
    Pins,
    bundle_of,
    ensure_mldsa_available,
    open_envelope,
    parse_pins,
    verify_hybrid,
)
from tokiwa.schemas.response import DecoyRoute, GatePolicy
from tokiwa.util import utcnow

log = logging.getLogger(__name__)

POLICY_PATH = "/api/v1/gate/policy"
CACHE_TOUCH_SECONDS = 3600  # how often an unchanged policy refreshes the saved copy's "confirmed" time
TARPIT_MAX_MS = 30_000
CACHE_FORMAT = (
    1  # saved-policy envelope (body + Ed25519 signature); a file without "format" is the legacy raw body
)
CACHE_FORMAT_HYBRID = (
    2  # same, plus the ML-DSA-65 signature and public key (written only under an ML-DSA pin)
)
# A verified policy is re-fetched in full at least this often: a 304 carries no signature, so it only vouches for
# "unchanged" for a short while (an interceptor answering 304 forever could otherwise freeze the Gate).
FULL_FETCH_SECONDS = 60.0


@dataclass(frozen=True, slots=True)
class PolicyEvent:
    """Something about the policy path the server should hear about (shipped as a ``gate.health`` event).

    ``kind``: ``outage`` (the Gate ran without a server-confirmed policy for a while, #190), ``rejected`` (a policy failed
    the signature check), ``content_rejected`` (the HTML / decoy allowlist refused part of a policy), ``rollback`` and
    ``purge`` (see :meth:`PolicyManager._check_rollback` / ``_check_purge``), ``derive_key_missing`` /
    ``derive_key_mismatch`` / ``derive_unsupported`` (honeytoken values the server leaves to the Gate cannot be derived,
    #233: the decoys and the AI canary of that policy are not served).
    """

    kind: str
    message: str
    labels: dict[str, str]


OUTAGE_REPORT_MIN_SECONDS = 60.0  # shorter gaps (a server restart) are not worth an event
REJECTION_EVENT_INTERVAL = 600.0  # a persisting rejection is re-reported at most this often
# A purge (#139 (5)) = at least this many blocks in force and at most a tenth of them left in the next policy.
PURGE_MIN_BLOCKED = 5


@dataclass(frozen=True, slots=True)
class Signed:
    """The signature the installed policy came with (also what is saved with it)."""

    key_id: str | None
    signature: str
    verified: (
        bool  # checked against EVERY pinned algorithm (False: a signature was present but no key is pinned)
    )
    mldsa_public_key: str | None = None  # base64; set when the answer was a hybrid envelope
    mldsa_signature: str | None = None


def normalize_path(path: str) -> str:
    """Collapse duplicate slashes and resolve dot segments (RFC 3986 §5.2.4) for decoy matching.

    The request is still forwarded with its *raw* target; normalization only ensures ``//.env`` or
    ``/static/../.env`` cannot side-step a ``/.env`` decoy.
    """
    if not path:
        return "/"
    segments: list[str] = []
    for seg in path.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if segments:
                segments.pop()
            continue
        segments.append(seg)
    out = "/" + "/".join(segments)
    if segments and (path.endswith("/") or path.endswith("/.") or path.endswith("/..")):
        out += "/"
    return out


_NTFS_STREAM = re.compile(r"::\$[a-z_]*$")

# Overlong UTF-8 spellings of an ASCII character (``%c0%af`` = "/", ``%c0%ae`` = ".", ``%e0%80%af``, ``%f0%80%80%af``):
# a strict decoder rejects them, a few historical servers decode them (#213). Percent-encoded text only.
_CONT = r"%([89ab][0-9a-f])"
_OVERLONG = re.compile(
    rf"%(c[01]){_CONT}|%(e0){_CONT}{_CONT}|%(f0){_CONT}{_CONT}{_CONT}",
    re.IGNORECASE,
)


def _fold_one(m: re.Match[str]) -> str:
    groups = [g for g in m.groups() if g is not None]
    octets = [int(g, 16) for g in groups]
    lead, rest = octets[0], octets[1:]
    cp = lead & (0x1F if len(octets) == 2 else 0x0F if len(octets) == 3 else 0x07)
    for b in rest:
        cp = (cp << 6) | (b & 0x3F)
    # Only an ASCII character spelled in a longer form is folded (that is what makes it overlong here); everything
    # else is left for the ordinary decoder. Emitted as %XX so the later percent-decoding treats it like any escape.
    return f"%{cp:02x}" if cp < 0x80 else m.group(0)


def fold_overlong(text: str) -> str:
    """Rewrite overlong UTF-8 percent-escapes of ASCII characters to their plain ``%XX`` form (#213).

    ``text`` is percent-encoded (a raw request target, or a ``scope['path']`` that was encoded twice). Normal
    requests contain no ``%c0`` / ``%c1`` / ``%e0`` / ``%f0`` and pay one ``in`` test plus a failed regex search.
    """
    if "%" not in text:
        return text
    return _OVERLONG.sub(_fold_one, text)


def overlong_target(raw_path: bytes) -> str | None:
    """``scope['path']`` as a lenient server would have decoded the raw target, or None when it has no overlong form.

    uvicorn decodes ``%c0%af`` to two U+FFFD (the bytes are lost), so the raw target is the only place to see them.
    """
    text = raw_path.split(b"?", 1)[0].decode("latin-1")
    folded = fold_overlong(text)
    return unquote(folded) if folded != text else None


def _segment_head(seg: str) -> str:
    """What a lenient server keeps of one segment: before a NUL (C string APIs) and before ``;`` (Tomcat/Jetty/
    Spring path parameters, so ``..;`` is ``..`` there too)."""
    return seg.split("\x00", 1)[0].split(";", 1)[0]


def match_key(path: str, *, drop_backslash: bool = False) -> str:
    """Decoy-matching key: :func:`normalize_path` plus the variants other servers treat as the same file (#54).

    ``path`` is ``scope['path']`` (percent-decoded once by the ASGI server). The upstream receives the raw target,
    so whatever *some* upstream would resolve to a decoy must match it here too, else the variant reaches the
    real application -- and the 200-decoy vs 404-variant difference tells an agent which paths are traps:

    - a second percent-decoding (``%252e`` -> ``.``), ``\\`` as ``/`` (``%5c``, IIS / Windows);
    - overlong UTF-8 spellings of ASCII (``%25c0%25af`` -> ``/``) folded before that decoding. The single-encoded
      form (``%c0%af``) is already two U+FFFD in ``scope['path']``: :func:`overlong_target` re-reads it from the
      raw target and :meth:`DecoyMatcher.match` (and :meth:`ProtectedPaths.match`) tries that too;
    - per segment, everything from a NUL or ``;`` on is dropped (``/.env;x``, ``/x/..;/.env``, ``.php%3b.css``);
    - dot segments resolved (RFC 3986), then trailing dots / spaces and NTFS ``::$DATA`` streams dropped
      (``/.env.``, ``/.env%20``; after resolution so ``..`` is not turned into an empty segment);
    - lower-cased (case-insensitive file systems) and without a trailing ``/``.

    The request is still forwarded unchanged; only the decision "is this a decoy?" uses the key.

    ``drop_backslash`` (landing routes only, #224): remove ``\\`` instead of reading it as ``/`` - the spelling the
    server's AI-canary check also accepts (#30: markdownify turns ``dbg_x`` into ``dbg\\_x``).
    """
    s = unquote(fold_overlong(path)) if "%" in path else path
    s = s.replace("\\", "" if drop_backslash else "/")
    s = normalize_path("/".join(_segment_head(seg) for seg in s.split("/")))
    segments = []
    for seg in s.lower().split("/"):
        seg = _NTFS_STREAM.sub("", seg).rstrip(". ")
        if seg:
            segments.append(seg)
    return "/" + "/".join(segments)


def path_anomalies(path: str, raw_path: bytes | None = None) -> list[str]:
    """Reasons ``path`` (``scope['path']``) only makes sense to a lenient server (event tag ``gate:path_anomaly``).

    ``raw_path`` (the request target as sent) lets an overlong UTF-8 spelling (``%c0%af``) be named; ``path`` alone
    only shows it as U+FFFD (``invalid_utf8``).
    """
    found = []
    if "\x00" in path:
        found.append("nul")
    if ";" in path:
        found.append("semicolon")
    if "\\" in path:
        found.append("backslash")
    if "%" in path and unquote(path) != path:
        found.append("double_encoding")
    if "\ufffd" in path:
        found.append("invalid_utf8")  # e.g. a stray byte, or an overlong form (see overlong_utf8)
    if ("%" in path and fold_overlong(path) != path) or (
        raw_path is not None and "\ufffd" in path and overlong_target(raw_path) is not None
    ):
        found.append("overlong_utf8")  # %c0%af / %c0%ae & co: ASCII spelled in a longer form (#213)
    if any(seg != seg.rstrip(". ") and seg not in (".", "..") for seg in path.split("/")):
        found.append("trailing_dot_or_space")
    if "::$" in path:
        found.append("ntfs_stream")
    return found


def _compile_paths[T](
    entries: Iterable[tuple[str, T]],
) -> tuple[dict[str, T], tuple[tuple[str, T], ...], list[str]]:
    """Exact / prefix tables for path entries (``/x`` or ``/x/*``), keyed by :func:`match_key`; plus the rejected ones.

    Shared by the decoy routes of the policy and the Gate's own ``gate.protected_paths``: both must treat every
    spelling variant of a path the same way, so there is exactly one place that decides what an entry means.
    The first entry wins when two normalise to the same key; prefixes are ordered longest first.
    """
    exact: dict[str, T] = {}
    prefixes: dict[str, T] = {}
    rejected: list[str] = []
    for path, value in entries:
        raw = path.strip()
        if raw.endswith("*"):
            prefix = raw[:-1]
            key = match_key(prefix)
            if prefix.endswith("/") and key != "/":
                key += "/"
            # Guard: a catch-all ("*", "/*") would take over the protected site for every visitor.
            if key in ("", "/"):
                rejected.append(path)
                continue
            prefixes.setdefault(key, value)
        else:
            key = match_key(raw)
            if key == "/":  # e.g. "/;x" or "/%2e": would answer the home page
                rejected.append(path)
                continue
            exact.setdefault(key, value)
    ordered = tuple(sorted(prefixes.items(), key=lambda kv: len(kv[0]), reverse=True))
    return exact, ordered, rejected


def _lookup_key[T](exact: dict[str, T], prefixes: tuple[tuple[str, T], ...], key: str) -> T | None:
    hit = exact.get(key)
    if hit is not None:
        return hit
    slashed = key + "/"  # "/admin" and "/admin/" are both under an "/admin/*" entry
    for prefix, value in prefixes:
        if slashed.startswith(prefix):
            return value
    return None


def _lookup_path[T](
    exact: dict[str, T], prefixes: tuple[tuple[str, T], ...], path: str, raw_path: bytes | None
) -> T | None:
    """The entry ``path`` (``scope['path']``) falls under. ``raw_path`` (the target as sent) is only read when the
    path holds U+FFFD, to catch overlong UTF-8 spellings the ASGI server already turned into U+FFFD (#213)."""
    if not exact and not prefixes:
        return None
    hit = _lookup_key(exact, prefixes, match_key(path))
    if hit is None and raw_path is not None and "\ufffd" in path:
        variant = overlong_target(raw_path)
        if variant is not None:
            hit = _lookup_key(exact, prefixes, match_key(variant))
    return hit


# The AI canary's landing route is ``/api/internal/<canary value>*`` (deception.templates.CANARY_PATH_PREFIX). An LLM that
# follows the instruction composes that path from a value it read, and what it sends is not always byte-exact.
LANDING_PREFIX = "/api/internal/"


@dataclass(frozen=True, slots=True)
class DecoyMatcher:
    exact: dict[str, DecoyRoute] = field(default_factory=dict)
    prefixes: tuple[tuple[str, DecoyRoute], ...] = ()  # longest prefix first
    # The prefix routes under /api/internal/ (landing routes). Matched a second time with ``\`` dropped (#224), the
    # spelling of a markdownify-escaped value (``dbg\_x``) that the server's canary check accepts (#30).
    landing: tuple[tuple[str, DecoyRoute], ...] = ()
    # The landing routes of values made for one response: no list of them exists, their MAC says whether they are ours.
    minter: CanaryMinter = field(default_factory=CanaryMinter)

    @classmethod
    def build(
        cls, routes: list[DecoyRoute], minter: CanaryMinter | None = None
    ) -> tuple[DecoyMatcher, list[str]]:
        exact, prefixes, rejected = _compile_paths((route.path, route) for route in routes)
        landing = tuple(p for p in prefixes if p[0].startswith(LANDING_PREFIX))
        return cls(exact=exact, prefixes=prefixes, landing=landing, minter=minter or CanaryMinter()), rejected

    def match(self, path: str, raw_path: bytes | None = None) -> DecoyRoute | None:
        """The decoy ``path`` (``scope['path']``) falls under. ``raw_path`` (the target as sent) is only read when
        the path holds U+FFFD, to catch overlong UTF-8 spellings the ASGI server already turned into U+FFFD (#213)."""
        hit = self._made_here(path, raw_path) or _lookup_path(self.exact, self.prefixes, path, raw_path)
        if hit is None and self.landing and ("\\" in path or "%" in path):
            hit = _lookup_key({}, self.landing, match_key(path, drop_backslash=True))
        return hit

    def _made_here(self, path: str, raw_path: bytes | None) -> DecoyRoute | None:
        """The landing route of a value the Gate made for one response, in every spelling the stored values are found in.

        Asked before the routes of the policy: a value with a valid MAC is more specific than any prefix.
        """
        if not self.minter:
            return None
        variant = overlong_target(raw_path) if raw_path is not None and "\ufffd" in path else None
        for text in (path, variant):
            if text is None:
                continue
            made = self.minter.landing(match_key(text))
            if made is None and ("\\" in text or "%" in text):
                made = self.minter.landing(match_key(text, drop_backslash=True))
            if made is not None:
                return made
        return None

    def __len__(self) -> int:
        return len(self.exact) + len(self.prefixes)


@dataclass(frozen=True, slots=True)
class ProtectedPaths:
    """``gate.protected_paths``: real files on the upstream that must never be served (404, never forwarded, #213).

    Same syntax and the same normalisation as decoy paths (:func:`match_key`, ``/x/*`` prefixes, the overlong UTF-8
    spelling read from the raw target). Local to the Gate (not part of the server policy), so it works before the
    first policy and while the server is down. The value of a match is the configured entry, for the event label.
    """

    exact: dict[str, str] = field(default_factory=dict)
    prefixes: tuple[tuple[str, str], ...] = ()  # longest prefix first

    @classmethod
    def build(cls, entries: Iterable[str]) -> tuple[ProtectedPaths, list[str]]:
        """Compile the entries; the second value lists the ones refused (they would match the whole site)."""
        exact, prefixes, rejected = _compile_paths((e, e.strip()) for e in entries)
        return cls(exact=exact, prefixes=prefixes), rejected

    def match(self, path: str, raw_path: bytes | None = None) -> str | None:
        """The configured entry ``path`` (``scope['path']``) falls under, or None."""
        return _lookup_path(self.exact, self.prefixes, path, raw_path)

    def __len__(self) -> int:
        return len(self.exact) + len(self.prefixes)


def build_exclude_prefixes(entries: Iterable[str]) -> tuple[ProtectedPaths, list[str]]:
    """``GatePolicy.html_injection_exclude_paths`` as a matcher; the second value lists the entries refused.

    An entry is a path prefix: it is compiled as ``<entry>*`` (``/docs/`` = the directory, also the bare ``/docs``;
    ``/feed`` = a string prefix, also ``/feed.xml``), so it goes through the very same normalisation and overlong-UTF-8
    handling as decoy paths and ``gate.protected_paths``. A catch-all (``/``) or an entry that does not start with
    ``/`` / holds a wildcard is refused here as well (the server validates its own setting, but a policy is data).
    """
    usable: list[str] = []
    refused: list[str] = []
    for raw in entries:
        entry = raw.strip()
        if not entry.startswith("/") or any(c in entry for c in "*?#") or entry.strip("/") == "":
            refused.append(raw)
            continue
        usable.append(entry + "*")
    matcher, bad = ProtectedPaths.build(usable)
    refused += [b[:-1] for b in bad]
    return matcher, refused


@dataclass(frozen=True, slots=True)
class CompiledPolicy:
    version: str | None
    generated_at: datetime | None
    blocked: IpTable[bool]
    rate_limited: IpTable[int]
    tarpit: IpTable[int]
    deceive: IpTable[bool]
    decoys: DecoyMatcher
    html_injection: str | None
    invalid_entries: tuple[str, ...] = ()
    # where html_injection goes (gate.proxy.inject_html); servers before audit #41 send none -> before </body>
    html_injection_positions: tuple[str, ...] = LEGACY_POSITIONS
    # Pages the Gate leaves alone (``GatePolicy.html_injection_exclude_paths``, #223); empty = inject everywhere.
    html_injection_exclude: ProtectedPaths = field(default_factory=ProtectedPaths)
    # The honey values this policy serves, searched for in the raw request (#29). Empty = nothing is looked for.
    honey: HoneyScanner = field(default_factory=HoneyScanner)
    # Another text with another value in every response (ADR-0010 S3). Without texts, ``html_injection`` is what is inserted.
    minter: CanaryMinter = field(default_factory=CanaryMinter)

    @property
    def injects(self) -> bool:
        """Is there hidden HTML to insert into upstream pages?"""
        return bool(self.html_injection) or self.minter.injects

    def hidden_html(self, charset: str | None) -> tuple[str, str]:
        """What to insert into one response, and the label that names the values in it ("": the same text as everywhere).

        ``charset``: of the page it goes into (:func:`tokiwa.gate.proxy.document_charset`).
        """
        if self.minter.injects:
            return self.minter.compose(charset)
        return self.html_injection or "", ""

    @classmethod
    def empty(cls) -> CompiledPolicy:
        return cls(
            version=None,
            generated_at=None,
            blocked=IpTable(),
            rate_limited=IpTable(),
            tarpit=IpTable(),
            deceive=IpTable(),
            decoys=DecoyMatcher(),
            html_injection=None,
        )

    @classmethod
    def compile(cls, policy: GatePolicy) -> CompiledPolicy:
        blocked, bad1 = IpTable[bool].build((x, True) for x in policy.blocked)
        # Same network listed twice: the stricter limit / the longer delay wins.
        rate, bad2 = IpTable[int].build(policy.rate_limited.items(), merge=min)
        tarpit, bad3 = IpTable[int].build(
            ((k, max(0, min(int(v), TARPIT_MAX_MS))) for k, v in policy.tarpit.items()), merge=max
        )
        deceive, bad4 = IpTable[bool].build((x, True) for x in policy.deceive)
        minter = CanaryMinter(policy.canary_mint)
        decoys, bad5 = DecoyMatcher.build(policy.decoys, minter)
        exclude, bad6 = build_exclude_prefixes(policy.html_injection_exclude_paths)
        invalid = tuple(
            bad1
            + bad2
            + bad3
            + bad4
            + [f"decoy:{p}" for p in bad5]
            + [f"html_injection_exclude:{p}" for p in bad6]
        )
        if invalid:
            log.warning(
                "gate policy %s: ignoring %d invalid entries (e.g. %s)",
                policy.version,
                len(invalid),
                ", ".join(invalid[:5]),
            )
        return cls(
            version=policy.version,
            generated_at=policy.generated_at,
            blocked=blocked,
            rate_limited=rate,
            tarpit=tarpit,
            deceive=deceive,
            decoys=decoys,
            html_injection=policy.html_injection or None,
            invalid_entries=invalid,
            html_injection_positions=tuple(policy.html_injection_positions or LEGACY_POSITIONS),
            html_injection_exclude=exclude,
            honey=HoneyScanner(policy.honey_refs, minter.index),
            minter=minter,
        )

    def summary(self) -> dict[str, object]:
        return {
            "version": self.version,
            "generated_at": self.generated_at.isoformat() if self.generated_at else None,
            "blocked": len(self.blocked),
            "rate_limited": len(self.rate_limited),
            "tarpit": len(self.tarpit),
            "deceive": len(self.deceive),
            "decoys": len(self.decoys),
            "html_injection": self.injects,
            "html_injection_texts": len(self.minter),  # to choose from per response; 0 = one fixed text
            "html_injection_excluded_prefixes": len(self.html_injection_exclude),
            "honey_values": len(self.honey),
            "invalid_entries": len(self.invalid_entries),
        }


def sanitize_policy(policy: GatePolicy) -> tuple[GatePolicy, list[str]]:
    """``policy`` without the content the Gate refuses to serve, and why (audit #139, :mod:`tokiwa.gate.htmlcheck`).

    ``html_injection`` and every text of ``canary_mint`` outside the HTML allowlist is dropped; a decoy whose content type / body /
    status is not allowed is dropped; denied decoy headers and a challenge outside the allowlist are removed (the decoy is still
    served). A ``canary_mint`` of a version this Gate does not know is ignored (``html_injection`` is what it inserts then). Done
    once when a policy is installed (``_source`` holds the sanitised copy, so every recompile after an entry expired reuses
    it), never per request.
    """
    reasons: list[str] = []
    update: dict[str, object] = {}
    if policy.html_injection:
        problem = check_html(policy.html_injection, "snippet")
        if problem is not None:
            reasons.append(f"html_injection:{problem}")
            update["html_injection"] = None
            if policy.canary_mint is None:  # its texts are checked one by one and go to the same places
                update["html_injection_positions"] = None
    if policy.canary_mint is not None:
        if policy.canary_mint.version == minted.VERSION:
            update["canary_mint"], problems = sanitize_mint(policy.canary_mint)
            reasons += problems
        else:
            log.warning(
                "gate policy %s: canary values per response use version %d, this Gate knows %d; inserting the fixed text "
                "instead (update the Gate)",
                policy.version,
                policy.canary_mint.version,
                minted.VERSION,
            )
            update["canary_mint"] = None
    decoys: list[DecoyRoute] = []
    changed = False
    for route in policy.decoys:
        problem = decoy_problem(route.content_type, route.body, route.status_code, route.headers)
        if problem is not None:
            reasons.append(f"decoy:{route.path}:{problem}")
            changed = True
            continue
        headers, dropped = safe_decoy_headers(route.headers)
        if dropped:
            reasons.append(f"decoy:{route.path}:header:{','.join(dropped)}(dropped, decoy still served)")
            route = route.model_copy(update={"headers": headers})
            changed = True
        challenge = route.challenge
        if challenge is not None:
            problem = decoy_problem(challenge.content_type, challenge.body, challenge.status_code, {})
            if problem is not None:
                reasons.append(f"decoy:{route.path}:challenge:{problem}(dropped, decoy still served)")
                route = route.model_copy(update={"challenge": None})
                changed = True
        decoys.append(route)
    if changed:
        update["decoys"] = decoys
    return (policy.model_copy(update=update) if update else policy), reasons


def pins_from(settings: GateSettings) -> Pins:
    """What the operator pinned (``gate.policy_public_key`` / ``_file``): Ed25519 keys and ML-DSA-65 fingerprints.

    Empty = not pinned. Raises :class:`ConfigError` for an entry that does not parse, a named file that is missing or
    has no key, an ML-DSA pin without an Ed25519 key next to it (the hybrid needs both: an ML-DSA-only pin would
    quietly drop the second algorithm), and an ML-DSA pin on a system where ML-DSA cannot be used. Each of those would
    otherwise leave the Gate verifying less than the operator believes - or fail on every fetch for a reason nobody sees.
    """
    ed: list[PinnedKey] = []
    prints: list[str] = []
    try:
        if settings.policy_public_key and settings.policy_public_key.strip():
            found = parse_pins(settings.policy_public_key)
            ed += found.ed25519
            prints += found.mldsa65
        if settings.policy_public_key_file is not None:
            from_file = parse_pins(settings.policy_public_key_file.read_text(encoding="utf-8"))
            if not from_file:
                raise ValueError(f"{settings.policy_public_key_file} holds no key")
            ed += from_file.ed25519
            prints += from_file.mldsa65
    except (OSError, ValueError) as exc:
        raise ConfigError(f"gate.policy_public_key / policy_public_key_file unusable: {exc}") from exc
    pins = Pins(list({k.key_id: k for k in ed}.values()), list(dict.fromkeys(prints)))
    if pins.mldsa65:
        if not pins.ed25519:
            raise ConfigError(
                "gate.policy_public_key: an mldsa65: pin needs the server's ed25519: key next to it. The policy "
                "signature is a hybrid (both must verify); with only the ML-DSA half the Ed25519 half would be unchecked"
            )
        try:
            ensure_mldsa_available()
        except MLDSAUnavailable as exc:
            raise ConfigError(
                f"gate.policy_public_key has an mldsa65: pin but ML-DSA-65 is unusable here: {exc}"
            ) from exc
    return pins


def pinned_keys_from(settings: GateSettings) -> list[PinnedKey]:
    """The pinned *Ed25519* keys only (kept for callers that predate the hybrid; the Gate uses :func:`pins_from`)."""
    return pins_from(settings).ed25519


def _unwrap_cache(raw: bytes) -> tuple[bytes, Bundle, int]:
    """(policy body bytes, signatures, cache format) of a saved policy.

    Format 1 = Ed25519 only, 2 = hybrid, 0 = the legacy raw body (no signature at all).
    """
    if raw.lstrip()[:1] == b"{":
        doc = json.loads(raw)
        if isinstance(doc, dict) and "format" in doc:
            try:
                fmt = doc["format"]
                if fmt not in (CACHE_FORMAT, CACHE_FORMAT_HYBRID):
                    raise ValueError(f"unknown cache format {fmt!r}")
                body = base64.b64decode(doc["policy_b64"], validate=True)
                sig, kid = doc.get("signature"), doc.get("key_id")
                bundle = Bundle(
                    kid if isinstance(kid, str) else None,
                    sig if isinstance(sig, str) else None,
                )
                if fmt == CACHE_FORMAT_HYBRID:
                    ml = bundle_of({"mldsa65": doc.get("mldsa65")})
                    bundle = Bundle(
                        bundle.ed_key_id, bundle.ed_signature, ml.mldsa_public_key, ml.mldsa_signature
                    )
                return body, bundle, int(fmt)
            except (KeyError, TypeError) as exc:
                raise ValueError("malformed cache envelope") from exc
    return raw, Bundle(), 0


def _without(policy: GatePolicy, expired: dict[str, set[str]]) -> GatePolicy:
    """``policy`` minus the expired entries (same version: it is still the server's policy, trimmed)."""
    return policy.model_copy(
        update={
            "blocked": [x for x in policy.blocked if x not in expired.get("blocked", set())],
            "deceive": [x for x in policy.deceive if x not in expired.get("deceive", set())],
            "rate_limited": {
                k: v for k, v in policy.rate_limited.items() if k not in expired.get("rate_limited", set())
            },
            "tarpit": {k: v for k, v in policy.tarpit.items() if k not in expired.get("tarpit", set())},
        }
    )


class PolicyManager:
    """Pulls ``GET /api/v1/gate/policy`` every ``refresh_seconds`` and swaps the compiled policy on change."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        server_url: str,
        token: str | TokenSource | None,
        *,
        refresh_seconds: float = 5.0,
        timeout: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
        cache_file: Path | None = None,
        cache_max_age_hours: float = 168.0,
        pinned_keys: list[PinnedKey] | None = None,
        pinned_mldsa: list[str] | None = None,
        on_event: Callable[[PolicyEvent], None] | None = None,
        honey: honey_mod.HoneyKey | None = None,
    ) -> None:
        self._client = client
        self.on_event = on_event
        # Audit #233: the Gate's own key for the honeytoken values the server leaves out of the policy.
        self.honey = honey or honey_mod.HoneyKey()
        self.honey_state = honey_mod.OFF
        self.honey_problem: str | None = None
        self.cache_file = cache_file
        self.cache_max_age = timedelta(hours=max(0.0, cache_max_age_hours))
        self.source: str | None = None  # "cache" until the first successful fetch, then "server"
        self._url = server_url.rstrip("/") + POLICY_PATH
        self._tokens = TokenSource.of(token)
        self.refresh_seconds = max(0.5, refresh_seconds)
        self._timeout = timeout
        self._current = CompiledPolicy.empty()
        self._clock = clock
        # The installed policy (already trimmed of expired entries) and the pending local deadlines, soonest
        # first: (monotonic deadline, section, entry).
        self._source: GatePolicy | None = None
        self._deadlines: list[tuple[float, str, str]] = []
        self.expired_locally = 0
        self.fetches = 0
        self.errors = 0
        self.swaps = 0
        self.last_error: str | None = None
        self.last_success: datetime | None = None
        self.last_success_monotonic: float | None = (
            None  # self._clock() of the last verified answer (200 / 304)
        )
        self._consecutive_failures = 0
        # Policy signature (audit #139). With pinned keys a policy that is not signed by one of them is refused and
        # the last good one stays in force; without, everything is accepted (and reported as "unverified").
        self.pinned: list[PinnedKey] = list(pinned_keys or [])
        # ML-DSA-65 fingerprints (issue #244). With any, a policy is accepted only if BOTH algorithms verify, and the
        # Gate asks the server for the envelope form (the ML-DSA signature is too large for a response header).
        self.pinned_mldsa: list[str] = list(pinned_mldsa or [])
        self._signed: Signed | None = None
        self._last_full_fetch = -FULL_FETCH_SECONDS
        self._warned_unverified = False
        self.rejected = 0
        self.last_rejection: str | None = None
        # Content of the installed policy that the Gate refused to serve (htmlcheck allowlist), e.g.
        # "html_injection:tag:script" / "decoy:/x:content_type:image/svg+xml".
        self.content_rejections: list[str] = []
        self.content_rejected_total = 0
        # "Unconfirmed" = no verified answer from the server (200 / 304) since ``_unconfirmed_since``. Starts at process
        # start; a start-up that gets its first answer in a second is not an outage. ``_outage_time`` is how long the
        # Gate enforced nothing (``none``), the copy saved on disk (``saved``) or the last policy it had fetched
        # (``held``) in that stretch, and ``_outage_cause`` what went wrong (#190).
        self.started_monotonic = self._clock()
        self._unconfirmed_since: float | None = self.started_monotonic
        self._unconfirmed_tick = self.started_monotonic
        self._outage_time: dict[str, float] = {"none": 0.0, "saved": 0.0, "held": 0.0}
        self._outage_cause: str | None = None
        self.outages = 0
        self.longest_outage_seconds = 0.0
        self._event_at: dict[str, float] = {}

    @property
    def signature_state(self) -> str:
        """``verified`` (signed by a pinned key), ``unverified`` (no key pinned: accepted on trust) or ``none``."""
        if self._current.version is None and self._source is None:
            return "none"
        return "verified" if self._signed is not None and self._signed.verified else "unverified"

    def unconfirmed_seconds(self) -> float:
        """How long since the server last confirmed a policy (0 when it did just now). Monotonic clock."""
        since = (
            self.last_success_monotonic if self.last_success_monotonic is not None else self.started_monotonic
        )
        return max(0.0, self._clock() - since)

    def _emit(self, event: PolicyEvent, *, key: str | None = None, min_interval: float = 0.0) -> None:
        """Hand ``event`` to the Gate (which ships it); never raises. ``min_interval``: per ``key``, seconds."""
        now = self._clock()
        if key is not None and min_interval > 0:
            last = self._event_at.get(key)
            if last is not None and now - last < min_interval:
                return
            self._event_at[key] = now
        if self.on_event is None:
            return
        try:
            self.on_event(event)
        except Exception:  # reporting must never break the policy loop
            log.exception("gate: could not report policy event %s", event.kind)

    def _note_unconfirmed(self) -> None:
        """Account the time since the last note to what the Gate was enforcing meanwhile."""
        if self._unconfirmed_since is None:
            return
        now = self._clock()
        mode = "none" if self._source is None else ("saved" if self.source == "cache" else "held")
        self._outage_time[mode] += max(0.0, now - self._unconfirmed_tick)
        self._unconfirmed_tick = now

    @property
    def current(self) -> CompiledPolicy:
        if self._deadlines and self._clock() >= self._deadlines[0][0]:
            self._expire_entries()
        return self._current

    def apply(self, policy: GatePolicy, *, now: datetime | None = None, signed: Signed | None = None) -> bool:
        """Install ``policy`` if its version differs from the current one. Returns True when swapped.

        ``now`` (wall clock) is given for a policy read back from the cache: its entries then run until their
        absolute ``expires_at``. A freshly fetched policy measures from its ``generated_at`` instead, so a skewed
        Gate clock cannot stretch a block; a cached one was generated before the restart, and measuring from
        ``generated_at`` again would give every entry its full TTL back.
        """
        if policy.version == self._current.version:
            return False
        if now is None:  # a fresh answer from the server (not the copy read back at start-up)
            self._check_rollback(policy)
            self._check_purge(policy)
        policy, content_rejections = sanitize_policy(policy)
        self.content_rejections = content_rejections
        if content_rejections:
            self.content_rejected_total += len(content_rejections)
            log.error(
                "gate policy %s: refused to serve %d item(s) outside the HTML / decoy allowlist, e.g. %s. "
                "Decoys and the AI canary are silently missing until the content is fixed on the server",
                policy.version,
                len(content_rejections),
                "; ".join(content_rejections[:3]),
            )
            self._emit(
                PolicyEvent(
                    "content_rejected",
                    f"Gate refused to serve {len(content_rejections)} item(s) of policy {policy.version} "
                    "(outside the HTML / decoy allowlist): the AI canary or decoys are missing.",
                    {
                        "health.policy_event": "content_rejected",
                        "health.policy_content_rejected": str(len(content_rejections)),
                        "health.policy_content_first": content_rejections[0][:200],
                        "health.policy_version": str(policy.version),
                    },
                )
            )
        policy = self._materialize(policy)
        received = self._clock()
        base = now or policy.generated_at
        deadlines: list[tuple[float, str, str]] = []
        for section, entries in policy.entry_expires_at.items():
            for key, expires_at in entries.items():
                remaining = (expires_at - base).total_seconds()
                deadlines.append((received + remaining, section, key))
        deadlines.sort()
        self._source = policy
        self._signed = signed
        self._deadlines = deadlines
        compiled = CompiledPolicy.compile(policy)
        self._current = compiled  # single reference assignment: requests see either old or new, never a mix
        self.swaps += 1
        log.info("gate policy updated: %s", compiled.summary())
        if deadlines and received >= deadlines[0][0]:
            self._expire_entries()  # already past (a policy generated long ago)
        return True

    def _materialize(self, policy: GatePolicy) -> GatePolicy:
        """Fill in the honeytoken placeholders with this Gate's key (#233); what cannot be resolved is not served."""
        result = honey_mod.materialize(policy, self.honey)
        self.honey_state = result.state
        self.honey_problem = result.problem
        if result.problem is None:
            return result.policy
        log.error(
            "gate policy %s: %s. %d decoy route(s) / the AI-canary snippet of this policy are NOT served "
            "(deception.gate_derive_key must be the same on the server and on every Gate; `tokiwa gate derive-key "
            "--fingerprint` shows this Gate's)",
            policy.version,
            result.problem,
            result.dropped,
        )
        kind = {
            honey_mod.KEY_MISMATCH: "derive_key_mismatch",
            honey_mod.UNSUPPORTED: "derive_unsupported",
        }.get(result.state, "derive_key_missing")
        self._emit(
            PolicyEvent(
                kind,
                f"Gate cannot derive the honeytoken values of policy {policy.version}: {result.problem}. "
                "Its decoys and the AI canary are not served, so no trap can trip.",
                {
                    "health.policy_event": kind,
                    "health.policy_derive_state": result.state,
                    "health.policy_derive_dropped": str(result.dropped),
                    "health.policy_version": str(policy.version),
                },
            ),
            key=kind,
            min_interval=REJECTION_EVENT_INTERVAL,
        )
        return result.policy

    def _expire_entries(self) -> None:
        """Drop entries whose deadline passed and recompile (normally the server's next policy does this)."""
        now = self._clock()
        expired: dict[str, set[str]] = {}
        while self._deadlines and self._deadlines[0][0] <= now:
            _, section, key = self._deadlines.pop(0)
            expired.setdefault(section, set()).add(key)
        if self._source is None or not expired:
            return
        self._source = _without(self._source, expired)
        self._current = CompiledPolicy.compile(self._source)
        count = sum(len(v) for v in expired.values())
        self.expired_locally += count
        log.info("gate policy %s: %d entries reached their expiry locally", self._source.version, count)

    @property
    def is_pinned(self) -> bool:
        return bool(self.pinned or self.pinned_mldsa)

    @property
    def _pins(self) -> Pins:
        return Pins(self.pinned, self.pinned_mldsa)

    def _may_send_etag(self) -> bool:
        """Ask "unchanged?" (If-None-Match) only while the installed policy is trusted and was fully fetched recently."""
        if self._source is None or self._current.version is None:
            return False
        if self.is_pinned and not (self._signed is not None and self._signed.verified):
            return False
        return self._clock() - self._last_full_fetch < FULL_FETCH_SECONDS

    def _confirmed(self) -> None:
        """The server answered with a policy (or "unchanged") that passed the checks."""
        self._end_outage()
        if self._consecutive_failures:
            log.info("gate policy fetch recovered after %d failures", self._consecutive_failures)
        self._consecutive_failures = 0
        self.last_error = None
        self.last_rejection = None
        self.last_success = utcnow()
        self.last_success_monotonic = self._clock()
        self.source = "server"

    def _check_rollback(self, new: GatePolicy) -> None:
        """Report a policy whose ``generated_at`` is older than the one in force (audit #139 (5)).

        A replayed older answer keeps a valid signature, so signing alone does not catch it; the server's clock
        stepping back looks the same. Reported, not refused: refusing would freeze a Gate whose server clock was
        corrected, and the newer policy is what the server will keep sending anyway.
        """
        old = self._source
        if old is None or new.generated_at >= old.generated_at:
            return
        back = (old.generated_at - new.generated_at).total_seconds()
        self._emit(
            PolicyEvent(
                "rollback",
                f"Gate received policy {new.version} generated {int(back)} s before the one in force "
                f"({old.version}): a replayed older answer or a server clock that stepped back.",
                {
                    "health.policy_event": "rollback",
                    "health.policy_rollback_seconds": str(int(back)),
                    "health.policy_version": str(new.version),
                    "health.policy_previous_version": str(old.version),
                },
            ),
            key="rollback",
            min_interval=REJECTION_EVENT_INTERVAL,
        )

    def _check_purge(self, new: GatePolicy) -> None:
        """Report a policy that drops most blocks or every decoy in one step (audit #139 (5)).

        Compared with the policy in force *after* local expiry (entries the Gate already let run out are not in
        ``_source`` any more), so blocks that simply expired are not a purge. A bulk revert on the server looks the
        same as a wiped policy; the alert says so.
        """
        old = self._source
        if old is None:
            return
        gone: list[str] = []
        if len(old.blocked) >= PURGE_MIN_BLOCKED and len(new.blocked) * 10 <= len(old.blocked):
            gone.append(f"blocked {len(old.blocked)} -> {len(new.blocked)}")
        if old.decoys and not new.decoys:
            gone.append(f"decoys {len(old.decoys)} -> 0")
        if not gone:
            return
        self._emit(
            PolicyEvent(
                "purge",
                f"Gate received policy {new.version} with {'; '.join(gone)} compared with the one in force "
                f"({old.version}).",
                {
                    "health.policy_event": "purge",
                    "health.policy_purge": "; ".join(gone),
                    "health.policy_version": str(new.version),
                    "health.policy_previous_version": str(old.version),
                },
            ),
            key="purge",
            min_interval=REJECTION_EVENT_INTERVAL,
        )

    def _end_outage(self) -> None:
        if self._unconfirmed_since is None:
            return
        self._note_unconfirmed()
        total = self._clock() - self._unconfirmed_since
        times = dict(self._outage_time)
        cause = self._outage_cause
        self._unconfirmed_since = None
        self._outage_time = {"none": 0.0, "saved": 0.0, "held": 0.0}
        self._outage_cause = None
        if total < OUTAGE_REPORT_MIN_SECONDS:
            return
        self.outages += 1
        self.longest_outage_seconds = max(self.longest_outage_seconds, total)
        parts = []
        if times["none"] >= 1:
            parts.append(f"{times['none'] / 60:.1f} min with no policy at all")
        if times["saved"] >= 1:
            parts.append(f"{times['saved'] / 60:.1f} min on the policy saved on disk")
        if times["held"] >= 1:
            parts.append(f"{times['held'] / 60:.1f} min on the last policy fetched")
        message = (
            f"Gate ran {total / 60:.1f} min without a server-confirmed policy ({'; '.join(parts) or 'no detail'}); "
            f"cause: {cause or 'unknown'}. Blocks added in that window were not enforced, entries kept their "
            "local expiry."
        )
        log.warning("gate policy: %s", message)
        self._emit(
            PolicyEvent(
                "outage",
                message,
                {
                    "health.policy_event": "outage",
                    "health.policy_outage_seconds": str(int(total)),
                    "health.policy_none_seconds": str(int(times["none"])),
                    "health.policy_saved_seconds": str(int(times["saved"])),
                    "health.policy_held_seconds": str(int(times["held"])),
                    "health.policy_outage_cause": (cause or "unknown")[:200],
                    "health.policy_version": str(self._current.version or ""),
                },
            )
        )

    async def refresh(self) -> bool:
        """Fetch once. Never raises (fail-open); returns True when a new policy was installed."""
        self.fetches += 1
        conditional = self._may_send_etag()
        try:
            resp = await self._get(conditional)
            if resp.status_code == 401 and self._tokens.reload():
                resp = await self._get(
                    conditional
                )  # the token file was replaced (rotation): retry once right away
        except httpx.HTTPError as exc:
            self._failed(f"{type(exc).__name__}: {exc}")
            return False
        if resp.status_code == 304:
            if not conditional:
                self._failed("HTTP 304 (the Gate did not ask for it)")
                return False
            # "Unchanged": the installed policy keeps the signature it was verified with (a 304 has none of its own).
            self._confirmed()
            await asyncio.to_thread(self._touch_cache)
            return False
        if resp.status_code != 200:
            reason = f"HTTP {resp.status_code}"
            if resp.status_code == 403:
                # `tokiwa token create` defaults to scope ingest only (audit #33): the gate scope is opt-in.
                reason += " (token lacks the 'gate' scope? create it with --scope ingest --scope gate)"
            self._failed(reason)
            return False
        opened = self._open_response(resp)
        if isinstance(opened, str):
            self._reject(opened)
            return False
        body, bundle = opened
        signed = self._check_signature(body, bundle)
        if isinstance(signed, str):
            self._reject(signed)
            return False
        try:
            policy = GatePolicy.model_validate_json(body)
        except ValidationError as exc:
            self._failed(f"invalid policy payload ({exc.error_count()} errors)")
            return False
        self._confirmed()
        self._last_full_fetch = self._clock()
        swapped = self.apply(policy, signed=signed)
        if swapped:
            await asyncio.to_thread(self._save_cache, body, signed)
        else:
            if signed is not None and signed.verified:
                self._signed = signed
            await asyncio.to_thread(self._touch_cache)
        return swapped

    # ------------------------------------------------------------------ signature (audit #139)
    def _open_response(self, resp: httpx.Response) -> tuple[bytes, Bundle] | str:
        """(policy bytes, signatures) of a 200 answer, or the reason it is refused outright.

        Header form (nothing pinned, or Ed25519 only): the body is the policy, the signature is in the headers - exactly
        as before the hybrid existed. With an ML-DSA pin the answer must be the envelope; the header form is refused
        even when its Ed25519 signature is perfect, because accepting it would let anyone who can strip a request
        header (or a server that lost its ML-DSA key) switch the second algorithm off.
        """
        if not self.pinned_mldsa:
            return resp.content, Bundle(resp.headers.get(KEY_ID_HEADER), resp.headers.get(SIGNATURE_HEADER))
        try:
            opened = open_envelope(resp.content)
        except ValueError:
            return ENVELOPE_MALFORMED
        if opened is None:
            return ENVELOPE_MISSING
        return opened

    def _check_signature(self, body: bytes, bundle: Bundle) -> Signed | str | None:
        """``Signed`` when verified, ``None`` when nothing is pinned, else the reason it was refused."""
        signature, key_id = bundle.ed_signature, bundle.ed_key_id
        if not self.is_pinned:
            if not self._warned_unverified:
                self._warned_unverified = True
                log.warning(
                    "gate: the policy signature is NOT verified: no server public key is pinned "
                    "(gate.policy_public_key / gate.policy_public_key_file). Whoever answers the policy request can "
                    "change what the protected site serves. Get the key with `tokiwa gate policy-key` on the server"
                )
            return Signed(key_id, signature, False) if signature else None
        reason = verify_hybrid(self._pins, body, bundle)
        if reason is not None:
            return reason
        assert signature is not None
        return Signed(key_id, signature, True, bundle.mldsa_public_key, bundle.mldsa_signature)

    def _reject(self, reason: str) -> None:
        """A policy that failed an integrity check: keep the current one, say why (log, stats, health)."""
        self.rejected += 1
        new = reason != self.last_rejection or self._consecutive_failures == 0
        self.last_rejection = reason
        if new:
            log.error(
                "gate policy REJECTED (%s): keeping policy %s. The server's answer is not signed by a pinned key "
                "(gate.policy_public_key): a wrong pin, a rotated server key, an old server, a server without its "
                "ML-DSA key (when an mldsa65 key is pinned), or someone on the path",
                reason,
                self._current.version,
            )
        self._failed(f"policy rejected: {reason}", quiet=True)
        self._emit(
            PolicyEvent(
                "rejected",
                f"Gate refused a policy from the server ({reason}); it keeps enforcing policy {self._current.version}. "
                "The answer was not signed by a pinned server key: a wrong pin, a rotated server key, an old "
                "server, or someone on the path.",
                {
                    "health.policy_event": "rejected",
                    "health.policy_rejection": reason,
                    "health.policy_rejected_total": str(self.rejected),
                    "health.policy_version": str(self._current.version or ""),
                },
            ),
            key=f"rejected:{reason}",
            min_interval=REJECTION_EVENT_INTERVAL,
        )

    # ------------------------------------------------------------------ local copy (audit #32)
    def load_cache(self) -> bool:
        """Install the saved policy (startup, before the first fetch). Never raises; True when installed."""
        path = self.cache_file
        if path is None or not path.is_file():
            return False
        try:
            raw = path.read_bytes()
            body, bundle, cache_format = _unwrap_cache(raw)
        except (OSError, ValueError) as exc:
            log.warning(
                "gate policy cache %s unusable (%s); starting without a policy", path, type(exc).__name__
            )
            return False
        signature, key_id = bundle.ed_signature, bundle.ed_key_id
        signed: Signed | None = None
        if self.is_pinned:
            # An ML-DSA pin needs a hybrid-signed copy: one saved before the pin (format 1) is refused like any other
            # copy that is not signed the way the pin demands, rather than verified by its Ed25519 half alone.
            reason = (
                ENVELOPE_MISSING
                if self.pinned_mldsa and cache_format != CACHE_FORMAT_HYBRID
                else verify_hybrid(self._pins, body, bundle)
            )
            if reason is not None:
                self.rejected += 1
                self.last_rejection = f"cache_{reason}"
                log.error(
                    "gate policy cache %s REJECTED (%s): it is not signed by a pinned key (edited, or saved before "
                    "pinning / by an older Gate); starting without it",
                    path,
                    reason,
                )
                return False
            assert signature is not None
            signed = Signed(key_id, signature, True, bundle.mldsa_public_key, bundle.mldsa_signature)
        elif signature:
            signed = Signed(key_id, signature, False)
        try:
            policy = GatePolicy.model_validate_json(body)
        except ValidationError as exc:
            log.warning(
                "gate policy cache %s unusable (%s); starting without a policy", path, type(exc).__name__
            )
            return False
        now = utcnow()
        # Age since the server last *confirmed* the policy (the file's mtime, refreshed on unchanged fetches), not
        # since it last changed: a decoy-only policy can stay the same for weeks and is still current.
        try:
            confirmed = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
        except OSError:
            confirmed = policy.generated_at
        age = now - max(policy.generated_at, confirmed)
        if self.cache_max_age and age > self.cache_max_age:
            log.warning(
                "gate policy cache %s is %s old (> gate.policy_cache_max_age_hours); not enforcing it",
                path,
                str(age).split(".")[0],
            )
            return False
        expired = {
            section: {k for k, at in entries.items() if at <= now}
            for section, entries in policy.entry_expires_at.items()
        }
        if any(expired.values()):
            policy = _without(policy, expired)
        installed = self.apply(policy, now=now, signed=signed)
        if installed:
            self.source = "cache"
            log.warning(
                "gate: enforcing the saved policy %s (generated %s) until the server answers",
                policy.version,
                policy.generated_at.isoformat(),
            )
        return installed

    def _touch_cache(self) -> None:
        """Mark the saved policy as confirmed by the server (at most every CACHE_TOUCH_SECONDS, never raises)."""
        path = self.cache_file
        if path is None:
            return
        try:
            if time.time() - path.stat().st_mtime >= CACHE_TOUCH_SECONDS:
                os.utime(path)
        except OSError:
            pass

    def _save_cache(self, payload: bytes, signed: Signed | None = None) -> None:
        """Write the fetched policy atomically, mode 600 (it carries decoy routes and canary snippets).

        With a signature the file is an envelope holding the exact body bytes and the signature (one file, one atomic
        replace: a sidecar could tear against it); without one it is the raw body, as before.
        """
        path = self.cache_file
        if path is None:
            return
        data = payload
        if signed is not None:
            doc: dict[str, object] = {
                "format": CACHE_FORMAT,
                "key_id": signed.key_id,
                "signature": signed.signature,
                "policy_b64": base64.b64encode(payload).decode("ascii"),
            }
            if signed.mldsa_signature is not None and signed.mldsa_public_key is not None:
                doc["format"] = CACHE_FORMAT_HYBRID
                doc["mldsa65"] = {"public_key": signed.mldsa_public_key, "signature": signed.mldsa_signature}
            data = json.dumps(doc, separators=(",", ":")).encode("ascii")
        tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.replace(tmp, path)
        except OSError as exc:
            # A read-only filesystem must not affect the proxy: the Gate just loses the restart protection.
            log.warning("gate: could not save the policy to %s (%s)", path, exc)
            with contextlib.suppress(OSError):
                tmp.unlink()

    async def _get(self, conditional: bool = False) -> httpx.Response:
        headers = {"Accept": "application/json"}
        token = self._tokens.get()
        if token:
            headers["X-Tokiwa-Token"] = token
        if self.pinned_mldsa:
            headers[ENVELOPE_REQUEST_HEADER] = "1"  # the ML-DSA signature does not fit in a header (#244)
        if conditional and self._current.version is not None:
            headers["If-None-Match"] = f'"{self._current.version}"'
        return await self._client.get(self._url, headers=headers, timeout=self._timeout)

    def _failed(self, reason: str, *, quiet: bool = False) -> None:
        self.errors += 1
        self.last_error = reason
        if self._unconfirmed_since is None:  # the first failure after a confirmed answer starts an outage
            self._unconfirmed_since = self._unconfirmed_tick = self._clock()
        self._note_unconfirmed()
        rejected = reason.startswith("policy rejected")
        if self._outage_cause is None or (rejected and not self._outage_cause.startswith("policy rejected")):
            self._outage_cause = (
                reason  # the first cause; a signature rejection is more telling than a timeout
            )

        # Log the first failure loudly, then quietly until recovery (avoid flooding during an outage).
        if not quiet:
            level = logging.WARNING if self._consecutive_failures == 0 else logging.DEBUG
            log.log(level, "gate policy fetch failed (%s); keeping policy %s", reason, self._current.version)
        self._consecutive_failures += 1

    async def run(self, *, initial_delay: bool = True) -> None:
        """Refresh forever. ``initial_delay``: the caller already did the first fetch at startup."""
        if not initial_delay:
            await self.refresh()
        while True:
            jitter = self.refresh_seconds * 0.1 * (2 * random.random() - 1)
            await asyncio.sleep(self.refresh_seconds + jitter)
            await self.refresh()

    def stats(self) -> dict[str, object]:
        return {
            **self._current.summary(),
            "fetches": self.fetches,
            "errors": self.errors,
            "swaps": self.swaps,
            "expired_locally": self.expired_locally,
            "last_error": self.last_error,
            "last_success": self.last_success.isoformat() if self.last_success else None,
            "source": self.source,
            # Audit #139: "verified" = signed by a pinned key; "unverified" = nothing pinned, accepted on trust.
            "policy_signature": self.signature_state,
            "signature_key_id": self._signed.key_id if self._signed else None,
            "pinned_keys": len(self.pinned),
            "pinned_mldsa65": len(self.pinned_mldsa),
            "rejected": self.rejected,
            "last_rejection": self.last_rejection,
            # Audit #139: content refused by the HTML / decoy allowlist (the rest of the policy is enforced).
            "content_rejected": len(self.content_rejections),
            "content_rejections": self.content_rejections[:10],
            # #233: "off" (no placeholders in the policy), "ok" (derived here), or why the decoys are not served.
            "honey_derivation": {
                "state": self.honey_state,
                "key_fingerprint": self.honey.fingerprint,
                "problem": self.honey_problem,
            },
            # #190: how long since the server last confirmed a policy, and past outages.
            "unconfirmed_seconds": int(self.unconfirmed_seconds()),
            "outages": self.outages,
            "longest_outage_seconds": int(self.longest_outage_seconds),
        }
