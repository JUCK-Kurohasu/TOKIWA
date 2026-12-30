"""A keyed reference to the credential of a request (ADR-0009 S3, #49 / #192).

People who run the same client behind one NAT address share one actor session, and their requests together can have the
rhythm of an LLM agent. What tells them apart is the credential each of them sends, and the Gate masks exactly that. With
``gate.credential_ref_key`` set, the Gate adds the label ``gate.credential_ref`` = ``<kind>:<16 hex>``, the first 64 bits of

    HMAC-SHA256(key, PREFIX | kind | credential)

so the server can see *that* two requests used the same credential, and nothing about the credential.

* **Keyed, not hashed**: a plain hash of ``Basic`` credentials or of a short API key can be found by trying words. Without
  the key a reference cannot be tested against a guess.
* **The key stays on the Gate.** The server only compares references, so it never needs the key; somebody who reads the
  database (or the server's environment) cannot test guesses either. That is why ``deception.gate_derive_key``, which the
  server has too, is refused here. Gates in front of the same site need the same key, or one client gets a different
  reference on each of them; ``/__tokiwa/health`` shows a fingerprint of the key to compare.
* **Trust** is the same as for ``gate.honey_refs``: written by the sender, so it counts only on a ``gate.*`` event whose
  token has the gate scope (not marked ``ingest.trust=low``).

One request has one reference: the session cookie if there is one, else ``Authorization``, else an API-key header. The
cookie comes first because a browser sends it with every request, while its scripts add ``Authorization`` to some of them:
the other order would show one user as two. Only values that stay the same between requests are of use, so schemes that
sign each request (AWS4-HMAC-SHA256, Digest, OAuth 1, Hawk, ...) get no reference, and neither do cookies outside the list.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Iterable, Mapping

from tokiwa.config import DeceptionSettings, GateSettings
from tokiwa.deception.gate_derive import GateDeriveError, fingerprint, parse_key

CREDENTIAL_LABEL = "gate.credential_ref"
# tokiwa.api.routes.ingest.LABEL_TRUST / TRUST_LOW (not imported: no dependency on the API layer; a test pins the values).
TRUST_LABEL = "ingest.trust"
TRUST_LOW = "low"

PREFIX = b"tokiwa.gate.credential-ref.v1"  # versioned: a different derivation needs a new prefix
REF_CHARS = 16

COOKIE = "cookie"
AUTHORIZATION = "authorization"
API_KEY = "api_key"
_REF = re.compile(rf"(?:{COOKIE}|{AUTHORIZATION}|{API_KEY}):[0-9a-f]{{{REF_CHARS}}}")

# Session cookies whose value names a session kept on the server, so it stays the same from login to logout: PHP, Java,
# ASP.NET, Django, Express, and the generic ones. From memory, not checked against each project (TODO(verify)). Left out on
# purpose: cookies that hold the session itself (Flask / Rails ``session``, ``laravel_session``), whose value may change
# with every response. gate.credential_ref_cookies adds names.
SESSION_COOKIES = (
    "phpsessid",
    "jsessionid",
    "asp.net_sessionid",
    ".aspnetcore.session",
    "sessionid",
    "connect.sid",
    "session_id",
    "sid",
)
# Authorization schemes with one value for the whole session.
STATIC_SCHEMES = frozenset({"basic", "bearer", "token", "apikey", "api-key", "key", "dpop"})
API_KEY_HEADERS = ("x-api-key", "api-key", "x-auth-token")
# What a script sends when it has no credential yet; many users share these.
_NO_VALUE = frozenset({"", "null", "undefined", "none", "nil", "false"})

_COOKIE_HEADER = b"cookie"
_AUTH_HEADER = b"authorization"
_API_KEY_HEADERS = tuple(n.encode() for n in API_KEY_HEADERS)
_WANTED = frozenset({_COOKIE_HEADER, _AUTH_HEADER, *_API_KEY_HEADERS})

# A credential header longer than this (all of its lines) gets no reference: no client sends one, and a part of it could name
# another session.
MAX_CREDENTIAL_CHARS = 64 * 1024

_COOKIE_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]{1,128}")  # RFC 6265 / 9110 token, lower case


class CredentialRefError(ValueError):
    """``gate.credential_ref_key`` or ``gate.credential_ref_cookies`` is unusable. Never carries what was configured."""


class CredentialRefs:
    """Turns the raw headers of a request into its reference."""

    def __init__(self, key: bytes, cookies: Iterable[str] = ()) -> None:
        self._key = key
        self.fingerprint = fingerprint(key)  # to compare Gates; says nothing about the key
        names = [n.strip().lower() for n in cookies]
        for i, name in enumerate(names, 1):
            if not _COOKIE_NAME.fullmatch(name):
                # The entry is not quoted: somebody may have pasted the cookie with its value.
                raise CredentialRefError(
                    f"gate.credential_ref_cookies is unusable: entry {i} is not the name of a cookie (no value, no space)"
                )
        # The names given by the operator first: they know their site.
        self._cookies = tuple(dict.fromkeys([*names, *SESSION_COOKIES]))

    @classmethod
    def from_settings(cls, gate: GateSettings, deception: DeceptionSettings) -> CredentialRefs | None:
        """What ``gate.credential_ref_key`` configures; None = not set, no references. Raises CredentialRefError."""
        raw = (
            gate.credential_ref_key.get_secret_value().strip() if gate.credential_ref_key is not None else ""
        )
        if not raw:
            return None
        try:
            key = parse_key(raw)
        except GateDeriveError as exc:
            raise CredentialRefError(f"gate.credential_ref_key is unusable: {exc}") from None
        shared = (
            deception.gate_derive_key.get_secret_value().strip()
            if deception.gate_derive_key is not None
            else ""
        )
        if raw.lower() == shared.lower():
            raise CredentialRefError(
                "gate.credential_ref_key is unusable: it is the key in deception.gate_derive_key, which the server has too "
                "(make another one with `tokiwa gate derive-key`)"
            )
        return cls(key, gate.credential_ref_cookies)

    def ref(self, kind: str, value: str) -> str:
        msg = b"\x00".join((PREFIX, kind.encode(), value.encode("utf-8", "surrogateescape")))
        return f"{kind}:{hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:REF_CHARS]}"

    def of(self, raw_headers: Iterable[tuple[bytes, bytes]]) -> str | None:
        """The reference of a request, or None when it carries no credential of a kind this module knows."""
        found: dict[bytes, list[str]] = {}
        for k, v in raw_headers:
            name = k.lower()
            if name in _WANTED:
                found.setdefault(name, []).append(v.decode("latin-1"))
        found = {n: lines for n, lines in found.items() if sum(map(len, lines)) <= MAX_CREDENTIAL_CHARS}
        if not found:
            return None
        if (value := self._session_cookie(found.get(_COOKIE_HEADER, []))) is not None:
            return self.ref(COOKIE, value)
        if (value := _authorization(found.get(_AUTH_HEADER, []))) is not None:
            return self.ref(AUTHORIZATION, value)
        for name in _API_KEY_HEADERS:
            if (value := _single(found.get(name, []))) is not None:
                return self.ref(API_KEY, value)
        return None

    def _session_cookie(self, lines: list[str]) -> str | None:
        if not lines:
            return None
        jar: dict[str, str] = {}
        for line in lines:
            for part in line.split(";"):
                name, eq, value = part.partition("=")
                if eq:
                    jar.setdefault(name.strip().lower(), value.strip().strip('"'))
        for name in self._cookies:
            value = jar.get(name, "")
            if value.lower() not in _NO_VALUE:
                # The name is part of it: two applications on one host may hand out the same id under different names.
                return f"{name}={value}"
        return None


def _single(lines: list[str]) -> str | None:
    """The one value of a header; None when it is missing, empty, or sent twice (which one counts is the site's guess)."""
    if len(lines) != 1:
        return None
    value = lines[0].strip()
    return None if value.lower() in _NO_VALUE else value


def _authorization(lines: list[str]) -> str | None:
    value = _single(lines)
    if value is None:
        return None
    scheme, _, rest = value.partition(" ")
    rest = rest.strip()
    if (
        not rest
    ):  # a bare key without a scheme, or a scheme without its token ("Bearer " of a page before login)
        return None if scheme.lower() in STATIC_SCHEMES else value
    if scheme.lower() not in STATIC_SCHEMES or rest.lower() in _NO_VALUE:
        return None
    return f"{scheme.lower()} {rest}"


def trusted_ref(dataset: str, labels: Mapping[str, str]) -> str | None:
    """The reference of an event that may carry one, else None (malformed, not a Gate event, or a token without the scope).

    An event of a Gate dataset from a token without the gate scope is marked ``ingest.trust=low`` at ingest: its label could
    be made up, for example to put requests into somebody else's session.
    """
    value = labels.get(CREDENTIAL_LABEL)
    if value is None or not dataset.startswith("gate.") or labels.get(TRUST_LABEL) == TRUST_LOW:
        return None
    return value if _REF.fullmatch(value) else None
