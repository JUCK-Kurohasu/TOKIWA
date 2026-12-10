"""The operator's "not found" answer (#246, decision C): ``gate.not_found_*``.

The Gate answers a ``gate.protected_paths`` request and the ``deceive`` generic 404 (``gate:decoy_generic``) itself.
With the built-in Apache-style page an attacker can tell that answer from the upstream's own 404. This module turns
four settings into one immutable response the operator chose (status, body file, content type, extra headers), so it
can look like the upstream's. Nothing is learned from the upstream and nothing is rendered per request, so there is no
run-time path for the requested URL to reach the body (no reflected-path XSS) and no way to replay a ``Set-Cookie``.

Everything is checked once, at start-up, and a bad value raises :class:`ConfigError` (the Gate refuses to start): a
named body file that is missing must not quietly turn into the built-in page, because the operator would believe the
answer matches the upstream while it does not (same rule as ``gate.policy_public_key_file``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from tokiwa.config import ConfigError, GateSettings
from tokiwa.gate.proxy import HOP_BY_HOP, Headers

GENERIC_404 = (
    b"<!DOCTYPE html>\n<html><head><title>404 Not Found</title></head>\n"
    b"<body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>\n"
)
DEFAULT_CONTENT_TYPE = "text/html; charset=utf-8"
DEFAULT_STATUS = 404
MAX_BODY_BYTES = 64 * 1024
MAX_HEADERS = 32
MAX_HEADER_VALUE_CHARS = 4096
# 200: SPA-style "every unknown path answers 200 with the app shell". 400-499: the usual "not found / forbidden" family.
# No 3xx: a redirect answered for every probe would carry a Location, and the one chosen here would stand out.
ALLOWED_STATUS = "200 or 400-499"

_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
# Headers the Gate owns, with the reason (shown in the start-up error).
_REFUSED: dict[str, str] = {
    "set-cookie": "it would hand the same session to every visitor who probes",
    "set-cookie2": "it would hand the same session to every visitor who probes",
    "content-length": "the Gate sets it from the body",
    "content-type": "it has its own setting (gate.not_found_content_type)",
    "content-encoding": "the body is sent as it is in the file; a coding would corrupt it",
    "date": "the Gate sets it (a second one would be a duplicate)",
    "cache-control": "the answer stays 'no-store' (a deceive 404 meant for one client must not be cached for all)",
    "cdn-cache-control": "the answer stays 'no-store'",
    "surrogate-control": "the answer stays 'no-store'",
}
for _name in HOP_BY_HOP:
    _REFUSED[_name.decode("ascii")] = "it is a hop-by-hop header"


@dataclass(frozen=True, slots=True)
class NotFoundResponse:
    """What the Gate sends for a protected path and for the deceive generic 404."""

    status: int = DEFAULT_STATUS
    body: bytes = GENERIC_404
    content_type: bytes = DEFAULT_CONTENT_TYPE.encode("ascii")
    headers: tuple[tuple[bytes, bytes], ...] = field(default_factory=tuple)
    configured: bool = False

    @property
    def mode(self) -> str:
        """``generic`` (the built-in page) or ``configured`` (for /__tokiwa/health; no body, no paths)."""
        return "configured" if self.configured else "generic"

    @property
    def sets_server(self) -> bool:
        """True when a configured ``server`` header replaces the one learned from the upstream."""
        return any(k == b"server" for k, _ in self.headers)

    def extra_headers(self) -> Headers:
        return list(self.headers)

    @classmethod
    def build(cls, settings: GateSettings) -> NotFoundResponse:
        """The response of ``settings``; :class:`ConfigError` when any ``gate.not_found_*`` value is unusable."""
        s = settings
        if (
            s.not_found_status == DEFAULT_STATUS
            and s.not_found_body_file is None
            and s.not_found_content_type is None
            and not s.not_found_headers
        ):
            return cls()
        status = _status(s.not_found_status)
        body = _body(s.not_found_body_file) if s.not_found_body_file is not None else GENERIC_404
        content_type = _content_type(s.not_found_content_type)
        return cls(
            status=status,
            body=body,
            content_type=content_type,
            headers=_headers(s.not_found_headers),
            configured=True,
        )


def _status(status: int) -> int:
    if status != 200 and not 400 <= status <= 499:
        raise ConfigError(
            f"gate.not_found_status={status!r}: must be {ALLOWED_STATUS} (200 = SPA-style fallback; redirects are "
            "not offered because a Location answered for every probe would stand out)"
        )
    return status


def _body(path: Path) -> bytes:
    try:
        if not path.is_file():
            raise ConfigError(
                f"gate.not_found_body_file {str(path)!r} is not a file (missing or a directory)"
            )
        size = path.stat().st_size
        if size > MAX_BODY_BYTES:
            raise ConfigError(
                f"gate.not_found_body_file {str(path)!r} is {size} bytes; the limit is {MAX_BODY_BYTES} (64 KiB)"
            )
        with path.open("rb") as handle:
            data = handle.read(MAX_BODY_BYTES + 1)  # the file may have grown since stat()
    except OSError as exc:
        raise ConfigError(f"gate.not_found_body_file {str(path)!r} unusable: {exc}") from exc
    if len(data) > MAX_BODY_BYTES:
        raise ConfigError(
            f"gate.not_found_body_file {str(path)!r} is larger than {MAX_BODY_BYTES} bytes (64 KiB)"
        )
    if not data:
        raise ConfigError(
            f"gate.not_found_body_file {str(path)!r} is empty (unset the setting to use the built-in page)"
        )
    return data


def _latin1(label: str, value: str) -> bytes:
    if any(c in value for c in "\r\n\x00"):
        raise ConfigError(f"{label}: CR / LF / NUL are not allowed (header injection)")
    try:
        return value.encode("latin-1")
    except UnicodeEncodeError as exc:
        raise ConfigError(f"{label}: only Latin-1 characters are allowed in a header value") from exc


def _content_type(value: str | None) -> bytes:
    if value is None:
        return DEFAULT_CONTENT_TYPE.encode("ascii")
    if not value.strip():
        raise ConfigError("gate.not_found_content_type is empty (unset it to use text/html; charset=utf-8)")
    return _latin1("gate.not_found_content_type", value.strip())


def _headers(raw: dict[str, str]) -> tuple[tuple[bytes, bytes], ...]:
    if len(raw) > MAX_HEADERS:
        raise ConfigError(f"gate.not_found_headers has {len(raw)} entries; the limit is {MAX_HEADERS}")
    out: list[tuple[bytes, bytes]] = []
    seen: set[str] = set()
    for name, value in raw.items():
        key = name.strip().lower()
        label = f"gate.not_found_headers[{name!r}]"
        if not key or not _TOKEN.match(key):
            raise ConfigError(f"{label}: not a valid HTTP header name")
        if key in _REFUSED:
            raise ConfigError(f"{label}: refused, {_REFUSED[key]}")
        if key in seen:
            raise ConfigError(f"{label}: listed twice (names are case-insensitive)")
        seen.add(key)
        if len(value) > MAX_HEADER_VALUE_CHARS:
            raise ConfigError(f"{label}: value longer than {MAX_HEADER_VALUE_CHARS} characters")
        out.append((key.encode("ascii"), _latin1(label, value)))
    return tuple(out)
