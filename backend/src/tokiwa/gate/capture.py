"""Turn one proxied request/response exchange into normalized, redacted :class:`Event` objects.

The gate is the only sensor that sees request *bodies* (access logs do not), which is what makes payload-level
detection (SQLi in JSON, prompt injection in chat APIs, credential stuffing) possible. Because bodies and
headers are attacker-controlled *and* may contain real user secrets, everything goes through
:mod:`tokiwa.llm.redact` here, before the event ever leaves the gate process. The fields an operator does not want
stored (``gate.capture_omit_fields``) lose their value first (:mod:`tokiwa.gate.minimise`).
"""

from __future__ import annotations

import codecs
import logging
import re
import time
import zlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from functools import partial

from tokiwa import payload_shapes
from tokiwa.config import GateSettings, RedactionSettings
from tokiwa.credential_ref import CREDENTIAL_LABEL, CredentialRefs
from tokiwa.deception import honey_label
from tokiwa.gate.honeyscan import HoneyScanner
from tokiwa.gate.minimise import GapScan, Hits, Minimiser
from tokiwa.gate.netmatch import parse_ip
from tokiwa.llm.redact import KEY_TEXT, redact_headers, redact_text
from tokiwa.llm.unescape import peel, unmarked
from tokiwa.schemas.events import DeceptionInfo, Endpoint, Event, EventKind, HttpInfo
from tokiwa.schemas.response import DecoyRoute
from tokiwa.util import utcnow

log = logging.getLogger(__name__)

DATASET_HTTP = "gate.http"
DATASET_DECEPTION = "gate.deception"
# gate.capture_omit_fields that applied to the event (the configured names, comma-separated; never a value).
OMITTED_FIELDS_LABEL = "gate.omitted_fields"
# Distinct header names kept per event. The web detectors inspect the first 64 entries of ``http.headers``
# (``detect.web_common.MAX_HEADERS``), so a larger map would hide its tail from them anyway.
MAX_CAPTURED_HEADERS = 64
# Repeats of one name recorded in ``header_order`` (enough to show "sent twice" without letting one repeated
# header fill the list).
MAX_ORDER_REPEATS = 2
# Repeated header lines are joined into one value of at most this size (one header sent 10,000 times).
MAX_JOINED_HEADER_CHARS = 8192
# Header values kept for the event, all names together. Each of them is masked as a whole before it is cut (audit #185), and
# that is by far the most expensive step of an event, so the text that goes into it needs a limit of its own: the capture
# limits only bound what comes out. Far more than clients send; web servers commonly refuse such a request.
MAX_RECORDED_HEADER_CHARS = 64 * 1024
# A header name is chosen by the sender too, and it is in the event twice (``headers`` and ``header_order``). Real ones have
# fewer than 40 characters.
MAX_HEADER_NAME_CHARS = 1024
# A longer Content-Type is stored as the event shows the header (masked and cut). The server reads its parameters (the
# multipart boundary) from this many characters (``detect.web_common._MAX_CT_CHARS``), so up to here it stays as it was sent.
MAX_CONTENT_TYPE_CHARS = 1024
# Header text searched for hidden attack shapes, per request. One value is cut at ``payload_shapes.MAX_SCAN_CHARS``, but a
# hundred lines of that size (``max_request_headers``) would still hold the Gate for a second. More than a web server takes
# for all headers together by default (Apache 100 x 8190 bytes, Go 1 MiB), so what is skipped would hardly reach an upstream.
MAX_HIDDEN_HEADER_CHARS = 1024 * 1024
# Of a value longer than ``payload_shapes.MAX_SCAN_CHARS`` the start and this much of the end are searched.
HIDDEN_TAIL_CHARS = 4096

# Captured wherever they appear in the request (audit #140): before, only the first 64 header lines were kept,
# so 64 dummy headers in front made User-Agent, Referer, Sec-Fetch-* ... vanish from the event while the
# upstream still received them. These are the headers detectors, deception provenance (``Sec-Fetch-*``,
# Origin, Referer), the respond auto-approval guard, client fingerprints and AI attribution read, plus every
# header the Gate strips or rewrites before forwarding (spoofing attempts stay visible). Kept well below
# MAX_CAPTURED_HEADERS so the arrival-order tail still has room.
PRIORITY_HEADERS = frozenset(
    {
        # identity of the client / request framing
        "host",
        "user-agent",
        "referer",
        "origin",
        "cookie",
        "authorization",
        "proxy-authorization",
        # API credentials: web.bola reads "no credential header on a Gate event" as an anonymous caller, so padding
        # must not be able to push them out of the event (detect.detectors.web_bola.CREDENTIAL_HEADERS)
        "x-api-key",
        "x-auth-token",
        "content-type",
        "content-length",
        "content-encoding",
        "transfer-encoding",
        "connection",
        # fingerprints (aidetect STABLE_FINGERPRINT_HEADERS) and header anomalies
        "accept",
        "accept-language",
        "accept-encoding",
        "dnt",
        "sec-gpc",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "x-requested-with",
        # fetch metadata: deception provenance / respond auto-approval guard (audit #133)
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
        "sec-fetch-user",
        "sec-purpose",
        "purpose",
        # client address / scheme claims (stripped or rewritten by gate.proxy, audit #138)
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-port",
        "x-forwarded-prefix",
        "x-forwarded-server",
        "x-forwarded-scheme",
        "x-forwarded-ssl",
        "front-end-https",
        "x-url-scheme",
        "x-original-forwarded-for",
        "x-real-ip",
        "true-client-ip",
        "cf-connecting-ip",
        "x-client-ip",
        "x-cluster-client-ip",
        "fastly-client-ip",
        "x-originating-ip",
        "client-ip",
        # routing / method overrides (stripped by gate.proxy, audit #147)
        "x-original-url",
        "x-rewrite-url",
        "x-override-url",
        "x-http-method-override",
        "x-http-method",
        "x-method-override",
        # payload carriers the web detectors inspect by name (detect.web_common.INJECTABLE_HEADERS)
        "x-api-version",
        "x-wap-profile",
    }
)
# Header fields that are not lists (RFC 9110 §5.3): a request carrying one of them twice is malformed, and the
# upstream may read either copy (Host / Content-Length disagreement is the classic smuggling and routing trick).
SINGLETON_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "content-type",
        "user-agent",
        "referer",
        "origin",
        "authorization",
        "x-forwarded-host",
        "x-real-ip",
        "true-client-ip",
        "cf-connecting-ip",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
        "x-original-url",
        "x-rewrite-url",
    }
)

_TEXT_MIME_EXACT = frozenset(
    {
        "application/json",
        "application/x-www-form-urlencoded",
        "application/xml",
        "application/javascript",
        "application/ecmascript",
        "application/graphql",
        "application/x-ndjson",
        "application/jsonl",
        "application/soap+xml",
        "application/x-yaml",
        "application/yaml",
        "application/csp-report",
    }
)
_BINARY_MIME_PREFIXES = ("image/", "audio/", "video/", "font/")
_BINARY_MIME_EXACT = frozenset(
    {
        "application/octet-stream",
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/x-protobuf",
        "application/protobuf",
        "application/grpc",
        "application/wasm",
        "application/msgpack",
        "application/x-msgpack",
        "application/cbor",
    }
)


def mime_type(content_type: str | None) -> str:
    if not content_type:
        return ""
    return content_type.split(";", 1)[0].strip().lower()


def classify_content_type(content_type: str | None) -> bool | None:
    """True = text, False = binary, None = unknown (sniff the bytes)."""
    mime = mime_type(content_type)
    if not mime:
        return None
    if mime.startswith("text/") or mime in _TEXT_MIME_EXACT:
        return True
    if mime.endswith("+json") or mime.endswith("+xml"):
        return True
    if mime.startswith(_BINARY_MIME_PREFIXES) or mime in _BINARY_MIME_EXACT:
        return False
    return None  # multipart/form-data, vendor types, ...: decide by content


def looks_textual(sample: bytes) -> bool:
    """Heuristic for unknown / multipart bodies: valid-ish UTF-8, no NULs, mostly printable."""
    if not sample:
        return True
    if b"\x00" in sample:
        return False
    text = codecs.getincrementaldecoder("utf-8")(errors="replace").decode(sample, final=False)
    if not text:
        return False
    bad = sum(1 for ch in text if ch == "�" or (ord(ch) < 32 and ch not in "\t\r\n\f"))
    return bad / len(text) <= 0.05


def decode_prefix(prefix: bytes, truncated: bool) -> str:
    """UTF-8 with replacement; a multibyte char cut by the capture limit is dropped instead of becoming U+FFFD."""
    return codecs.getincrementaldecoder("utf-8")(errors="replace").decode(prefix, final=not truncated)


def body_text(data: bytes, truncated: bool, content_type: str | None) -> str | None:
    """Decoded text of a (prefix of a) textual body; None for binary or empty bodies."""
    if not data:
        return None
    kind = classify_content_type(content_type)
    if kind is False or (kind is None and not looks_textual(data[:512])):
        return None
    return decode_prefix(data, truncated)


# Request Content-Encoding the Gate undoes before capture (audit #141). Upstreams such as Express body-parser or
# ASP.NET Core's request decompression inflate these, so a compressed SQLi reached the app but not the detectors.
_REQUEST_CODINGS: dict[str, tuple[int, ...]] = {
    "gzip": (16 + zlib.MAX_WBITS,),
    "x-gzip": (16 + zlib.MAX_WBITS,),
    "deflate": (zlib.MAX_WBITS, -zlib.MAX_WBITS),  # zlib-wrapped (correct) or raw (common in the wild)
}
MAX_REQUEST_CODINGS = 2  # "gzip, gzip" is decoded; deeper stacks are reported as unknown


@dataclass(slots=True)
class DecodedBody:
    data: bytes
    truncated: bool
    codings: tuple[str, ...] = ()  # the codings listed in Content-Encoding (minus identity)
    # identity | decoded | unknown (unsupported coding) | failed (corrupt stream) | empty (nothing captured)
    status: str = "identity"


def _inflate(data: bytes, wbits: int, limit: int) -> tuple[bytes, bool] | None:
    """Inflate at most ``limit`` output bytes. Returns (output, incomplete) or None when ``data`` is not this format.

    Concatenated gzip members are one valid gzip stream (and inflated as such by upstreams), so every member is
    read: a harmless first member must not hide the payload in the second.
    """
    out = bytearray()
    rest = data
    while True:
        d = zlib.decompressobj(wbits)
        try:
            out += d.decompress(rest, limit - len(out))
        except zlib.error:
            return (bytes(out), True) if out else None
        if len(out) >= limit and (d.unconsumed_tail or not d.eof):
            return bytes(out[:limit]), True  # output limit reached: the decompression-bomb guard
        if not d.eof:
            return bytes(out), True  # the captured compressed prefix ends mid-stream
        rest = d.unused_data
        if not rest or wbits != 16 + zlib.MAX_WBITS or len(out) >= limit:
            return bytes(out), bool(rest)


def decode_request_body(
    prefix: bytes, content_encoding: str | None, limit: int, truncated: bool
) -> DecodedBody:
    """Undo the request's ``Content-Encoding`` on the captured prefix, producing at most ``limit`` bytes.

    Only the prefix is inflated and the output is capped at the capture limit, so neither a decompression bomb
    nor a large compressed body costs more than ``capture_body_bytes`` of work and memory.
    """
    codings = tuple(
        c for c in (p.strip().lower() for p in (content_encoding or "").split(",")) if c and c != "identity"
    )
    if not codings:
        return DecodedBody(prefix, truncated)
    if not prefix or limit <= 0:  # nothing captured (and limit 0 would mean "unlimited" to zlib)
        return DecodedBody(prefix, truncated, codings, "empty")
    if len(codings) > MAX_REQUEST_CODINGS or any(c not in _REQUEST_CODINGS for c in codings):
        return DecodedBody(prefix, truncated, codings, "unknown")
    data = prefix
    for coding in reversed(codings):  # the last listed coding was applied last
        result = None
        for wbits in _REQUEST_CODINGS[coding]:
            result = _inflate(data, wbits, limit)
            if result is not None:
                break
        if result is None:
            return DecodedBody(prefix, truncated, codings, "failed")
        data, incomplete = result
        truncated = truncated or incomplete
    return DecodedBody(data, truncated, codings, "decoded")


class BodyCapture:
    """Keeps the first ``limit`` bytes of a streamed body, the last ``tail_limit`` bytes, and counts the total size.

    Bytes between the two are never stored, but up to ``payload_shapes.MAX_SCAN_CHARS`` of those past the head are
    classified as they stream by (ADR-0007 C, audit #21): padding a payload past the capture limit no longer hides
    it entirely, the event says which attack shapes were beyond the limit (classes only). The tail (audit #185)
    makes the common layout "padding, then the payload" visible to the signature detectors themselves; a body that
    fits in head + tail is kept whole (``gap`` = 0, ``prefix`` is all of it).

    ``follow`` (with ``gate.capture_omit_fields``): called with the head once something lies between it and the tail.
    The scan it returns sees every byte that is not kept, so that it knows which field the tail starts in.
    """

    __slots__ = (
        "_buf",
        "_follow",
        "_scan_tail",
        "_scanned",
        "_tail",
        "beyond_classes",
        "complete",
        "gap_scan",
        "limit",
        "size",
        "tail_limit",
    )

    def __init__(
        self, limit: int, tail_limit: int = 0, follow: Callable[[bytes], GapScan] | None = None
    ) -> None:
        self.limit = max(0, limit)
        self.tail_limit = max(0, tail_limit) if self.limit else 0  # limit 0 = capture off, tail included
        self._buf = bytearray()
        self._tail = bytearray()
        self.size = 0
        self.complete = False  # True once the whole body went through feed()
        self.beyond_classes: set[str] = set()
        self._scanned = 0
        self._scan_tail = ""  # end of the previous chunk, so a payload split across chunks is still seen
        self._follow = follow
        self.gap_scan: GapScan | None = None  # None: nothing between head and tail yet, or not followed

    def _follow_gap(self, rest: bytes) -> None:
        """Show the scan the bytes that ``rest`` pushes out of the tail window (they are kept nowhere)."""
        leaving = len(self._tail) + len(rest) - self.tail_limit
        if self._follow is None or leaving <= 0:
            return
        try:
            if self.gap_scan is None:
                self.gap_scan = self._follow(self.head)
            self.gap_scan.feed(bytes(self._tail[:leaving]) + rest[: max(0, leaving - len(self._tail))])
        except Exception:
            # Capture must never break proxying; without a scan the tail is left out of the event.
            log.exception("gate: lost the position in a request body (gate.capture_omit_fields)")
            self._follow = self.gap_scan = None

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        self.size += len(chunk)
        room = self.limit - len(self._buf)
        if room > 0:
            self._buf += chunk[:room]
            rest = chunk[room:]
        else:
            rest = chunk
        if rest and self.tail_limit:
            self._follow_gap(rest)
            self._tail += rest[-self.tail_limit :]
            if len(self._tail) > self.tail_limit:
                del self._tail[: -self.tail_limit]
        if rest and self._scanned < payload_shapes.MAX_SCAN_CHARS:
            part = rest[: payload_shapes.MAX_SCAN_CHARS - self._scanned].decode("utf-8", "replace")
            self._scanned += len(part)
            text = self._scan_tail + part
            self.beyond_classes |= payload_shapes.classify(text)
            self._scan_tail = text[-256:]

    @property
    def gap(self) -> int:
        """Bytes of the body kept neither in the head nor in the tail (0 when everything was kept)."""
        return max(0, self.size - len(self._buf) - len(self._tail))

    @property
    def head(self) -> bytes:
        return bytes(self._buf)

    @property
    def tail(self) -> bytes:
        """The last bytes, when something lies between them and the head (else they are part of :attr:`prefix`)."""
        return bytes(self._tail) if self.gap else b""

    @property
    def prefix(self) -> bytes:
        """The head, plus the tail when nothing lies between them (the whole body)."""
        return bytes(self._buf) + (b"" if self.gap else bytes(self._tail))

    @property
    def truncated(self) -> bool:
        return self.gap > 0 or not self.complete

    def text(self, content_type: str | None) -> str | None:
        """Decoded prefix for textual bodies; None for binary or empty bodies (size is still recorded)."""
        return body_text(self.prefix, self.truncated, content_type)


@dataclass(slots=True)
class HeaderCapture:
    """What :func:`capture_headers` kept of a request's header block, and what it had to leave out."""

    headers: dict[str, str]  # lower-cased name -> value (repeats joined), in arrival order
    order: list[str]  # arrival order of the kept names, each repeated at most MAX_ORDER_REPEATS times
    total: int  # header lines received
    dropped: int = 0  # header lines not kept (names beyond MAX_CAPTURED_HEADERS)
    clipped: int = 0  # names with repeats left out of the joined value (MAX_JOINED_HEADER_CHARS)
    omitted: dict[str, int] = field(default_factory=dict)  # name -> characters (MAX_RECORDED_HEADER_CHARS)
    duplicated: list[str] = field(default_factory=list)  # SINGLETON_HEADERS that arrived more than once

    @property
    def truncated(self) -> bool:
        return self.dropped > 0 or self.clipped > 0


def header_name(raw: bytes) -> str:
    """The name of a header line as the event has it: lower case, cut at :data:`MAX_HEADER_NAME_CHARS`."""
    return clip_value(raw.decode("latin-1").lower(), MAX_HEADER_NAME_CHARS, 0)[0]


def omit_longest(headers: dict[str, str], budget: int) -> dict[str, int]:
    """Replace the longest values by a truncation marker until the rest fits ``budget``; returns their lengths by name.

    A value is kept whole or not at all. Cutting it here, before it is masked, could cut a secret in two, and the masking
    does not recognise half a secret. The longest go first, so that a big header cannot push a small one (the User-Agent, a
    payload in a header of its own) out of the event. What is left out is still searched for attack shapes.
    """
    omitted: dict[str, int] = {}
    for name in sorted(headers, key=lambda n: len(headers[n])):
        budget -= len(headers[name])
        if budget < 0:
            headers[name], omitted[name] = clip_value(headers[name], 0, 0)
    return omitted


def capture_headers(
    raw: list[tuple[bytes, bytes]],
    *,
    priority: frozenset[str] = PRIORITY_HEADERS,
    limit: int = MAX_CAPTURED_HEADERS,
    total: int | None = None,
) -> HeaderCapture:
    """Lower-cased header map + arrival order for fingerprinting, bounded to ``limit`` distinct names.

    ``priority`` names present in the request are always kept, wherever they are; the remaining room goes to
    the other names in arrival order. Every line is still counted (``total`` / ``dropped``) so a truncated
    capture is visible on the event instead of looking like a request without those headers. ``total``: lines the
    client sent, when ``raw`` is only a part of them (:attr:`Exchange.header_lines`).

    Every value in the result is either complete or replaced by a marker, never cut (:func:`omit_longest`).
    """
    lines = [(header_name(k), v) for k, v in raw]
    total = len(lines) if total is None else total
    reserved = {name for name, _ in lines if name in priority}
    room = max(0, limit - len(reserved))
    cap = HeaderCapture(headers={}, order=[], total=total, dropped=total - len(lines))
    headers = cap.headers
    seen: dict[str, int] = {}
    clipped: set[str] = set()
    others = 0
    for name, value in lines:
        if name in headers:
            joiner = "; " if name == "cookie" else ", "
            if len(headers[name]) + len(joiner) + len(value) > MAX_JOINED_HEADER_CHARS:
                clipped.add(name)  # the whole line: the joined value is masked later (see omit_longest)
            else:
                headers[name] += joiner + value.decode("latin-1")
            if name in SINGLETON_HEADERS and name not in cap.duplicated:
                cap.duplicated.append(name)
        elif name in reserved or others < room:
            if name not in reserved:
                others += 1
            headers[name] = value.decode("latin-1")
        else:
            cap.dropped += 1
            continue
        seen[name] = seen.get(name, 0) + 1
        if seen[name] <= MAX_ORDER_REPEATS:
            cap.order.append(name)
    cap.clipped = len(clipped)
    cap.omitted = omit_longest(headers, MAX_RECORDED_HEADER_CHARS)
    return cap


@dataclass(slots=True)
class Exchange:
    """Mutable record of one request as it flows through the gate (raw values; redacted at build time)."""

    method: str
    scheme: str
    path: str
    query: str
    raw_headers: list[tuple[bytes, bytes]]
    client_ip: str | None  # effective client (right-most trusted X-Forwarded-For entry, else the TCP peer)
    client_port: int | None
    peer_ip: str | None = None  # TCP peer as seen by the gate
    server_ip: str | None = None
    server_port: int | None = None
    http_version: str | None = None
    body: BodyCapture = field(default_factory=lambda: BodyCapture(0))
    started_at: datetime = field(default_factory=utcnow)
    t0: float = field(default_factory=time.perf_counter)
    status: int | None = None
    response_size: int = 0
    response_content_type: str | None = None
    duration_ms: float | None = None
    tags: list[str] = field(default_factory=list)
    labels: dict[str, str] = field(default_factory=dict)
    decoy: DecoyRoute | None = None
    # The TCP peer is a trusted proxy, so its X-Forwarded-* values were used (#22). Decides what goes upstream too.
    forwarded_trusted: bool = False
    # Header lines the client sent, when raw_headers holds only some of them (a request that is not forwarded).
    header_lines: int | None = None
    header_bytes: int = 0  # size of all of them as sent

    def header(self, name: str) -> str | None:
        key = name.lower().encode("latin-1")
        for k, v in self.raw_headers:
            if k.lower() == key:
                return v.decode("latin-1")
        return None

    def tag(self, value: str) -> None:
        if value not in self.tags:
            self.tags.append(value)

    def finish(self) -> None:
        if self.duration_ms is None:
            self.duration_ms = round((time.perf_counter() - self.t0) * 1000.0, 3)


def _endpoint(host: str | None, port: int | None) -> Endpoint:
    """ASGI ``client``/``server`` hosts are usually IPs, but may be names (unix sockets, test transports)."""
    if host is None:
        return Endpoint(port=port)
    ip = parse_ip(host)
    if ip is None:
        return Endpoint(hostname=host, port=port)
    return Endpoint(ip=str(ip), port=port)


def clip_value(text: str, head: int, tail: int) -> tuple[str, int]:
    """``(value, omitted)``: the first ``head`` and last ``tail`` characters of ``text`` around a marker.

    Applied to values that were already masked (the whole value is masked first, so a secret cannot be cut in two
    and half of it kept). The marker ``...[truncated N chars]...`` says how much is missing; the server drops it again
    when its window (detection.web.max_inspect_chars / inspect_tail_chars) equals head / tail, and inspects the two
    ends as separate targets (audit #185, #212). ``tail`` = 0 keeps the head and a trailing marker only.
    """
    n = len(text)
    if n <= head + tail:
        return text, 0
    omitted = n - head - tail
    if tail <= 0:
        return f"{text[:head]}...[truncated {omitted} chars]", omitted
    return f"{text[:head]}...[truncated {omitted} chars]...{text[-tail:]}", omitted


# The characters the value pattern of ``tokiwa.llm.redact`` ("password=<value>") stops at: whatever follows one of
# them is not part of the value in front of it.
_TAIL_TERMINATORS = frozenset(" \t\r\n&;,\"'{}")
_TAIL_TERMINATOR_CHARS = " \t\r\n&;,\"'{}"
# "Bearer <token>" / "Basic <credentials>" cut inside the word: what follows it is the secret.
_AUTH_WORD_ENDS = frozenset(w[i:] for w in ("bearer", "basic") for i in range(len(w)))
_TAIL_LEAD_LIMIT = 256  # a token longer than this at the start of a tail is dropped up to here, then cut
_VALUE_POINTER = re.compile(r"""\s*[:=]\s*["']?""")
_PEM_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
_PEM_REST = re.compile(rf"{KEY_TEXT}*?-----END [A-Z ]*PRIVATE KEY-----")  # the same in decoded text


def _skip_token(text: str, start: int) -> tuple[int, int]:
    """``(token_start, end)``: the next token at or after ``start`` and the terminator behind it (all bounded).

    Terminators in front of the token are skipped first: a tail that starts with ``"`` or a space may start at the
    opening quote of a value, so the value behind it has to go too.
    """
    n = len(text)
    i = start
    while i < n and i - start < _TAIL_LEAD_LIMIT and text[i] in _TAIL_TERMINATORS:
        i += 1
    token_start = i
    stop = min(n, token_start + _TAIL_LEAD_LIMIT)
    while i < stop and text[i] not in _TAIL_TERMINATORS:
        i += 1
    if i < n and text[i] in _TAIL_TERMINATORS:
        i += 1
    return token_start, i


def _drop_token(text: str, start: int) -> int:
    """Where the next token at or after ``start`` ends, together with the value it leads to."""
    token_start, pos = _skip_token(text, start)
    for _ in range(4):
        last = text[token_start:pos].rstrip(_TAIL_TERMINATOR_CHARS)
        pointer = _VALUE_POINTER.match(text, pos)
        if pos < len(text) and (last.endswith((":", "=")) or last.lower() in _AUTH_WORD_ENDS):
            token_start, pos = _skip_token(text, pos)
        elif pointer is not None and pointer.end() > pos and any(c in pointer.group(0) for c in ":="):
            token_start, pos = _skip_token(text, pointer.end())
        else:
            break
    return pos


def trim_tail_start(text: str, encoded: bool = False) -> tuple[str, str]:
    """``(text, dropped)``: a captured tail without its first, probably partial token (and the value it led to).

    A tail starts at an arbitrary byte. If a secret was cut there, the part that follows the cut has lost its
    ``password=`` key, so the masking would not recognise it and it would be stored in clear. The first token is
    therefore dropped, and so is the next one when the dropped token ended with ``:`` / ``=`` or was ``Bearer`` /
    ``Basic`` (or its end), or when the text now starts with ``=`` / ``:`` (a key cut in two: ``ord":"hunter2"``).
    A private key whose ``BEGIN`` line is in the omitted part is masked up to its ``END`` line. The head needs none
    of this: it starts at the start of the body. Residual risk: a secret without a key or marker (a card number, a
    bare token) cut exactly at the start of the tail leaves a fragment of at most the first token's length; what
    the masking recognises in the rest is masked as usual.

    ``encoded`` (llm.redaction.match_encoded): JSON in a form or in another JSON shows its tokens only once the escaping is
    undone, and the place found above may then lie inside one of them, or between a key and its value. So the tokens
    of the decoded text are gone through up to there, and the last of them goes as a whole.
    """
    pos = _drop_token(text, 0)
    view, end = text, pos
    origin: Callable[[int], int] = int
    for layer in peel(text) if encoded else ():
        view, origin = unmarked(layer.text), layer.origin
    if view is not text:
        end = _drop_token(view, 0)
        while origin(end) < pos:
            end = end + 1 if view[end] in _TAIL_TERMINATORS else _drop_token(view, end)
        pos = origin(end)
    rest = text[pos:]
    key = _PEM_END.search(rest)
    if key is not None and "-----BEGIN" not in rest[: key.start()]:
        rest = "[REDACTED:private_key]" + rest[key.end() :]
    elif view is not text and (key := _PEM_REST.match(view, end)) is not None:
        rest = "[REDACTED:private_key]" + text[origin(key.end()) :]
    return rest, text[:pos]


def decode_tail(tail: bytes) -> tuple[str, int]:
    """``(text, skipped)``: UTF-8 with replacement; continuation bytes of a character cut by the capture start are dropped."""
    i = 0
    while i < len(tail) and i < 3 and 0x80 <= tail[i] <= 0xBF:
        i += 1
    return tail[i:].decode("utf-8", "replace"), i


class EventBuilder:
    """Builds redacted events. Holds the redaction config so the hot path does no settings lookups."""

    def __init__(
        self,
        *,
        sensor_id: str,
        capture_body_bytes: int,
        redaction: RedactionSettings,
        priority_headers: Iterable[str] = (),
        capture_field_chars: int = GateSettings.model_fields["capture_field_chars"].default,
        capture_tail_chars: int = GateSettings.model_fields["capture_tail_chars"].default,
        honey: Callable[[], HoneyScanner] | None = None,
        omit_fields: Iterable[str] = (),
        credential_refs: CredentialRefs | None = None,
    ) -> None:
        self.sensor_id = sensor_id
        # The scanner of the installed policy (#29); a callable, because the policy changes while the builder lives.
        self._honey = honey
        self._credential_refs = credential_refs  # gate.credential_ref_key (ADR-0009 S3)
        self.capture_body_bytes = capture_body_bytes
        self.capture_field_chars = capture_field_chars
        self.capture_tail_chars = capture_tail_chars
        self.redaction = redaction
        # What the event keeps of a value is decided by the capture limits (gate.capture_*), not by
        # llm.redaction.max_field_chars, which sizes LLM prompts (audit #185): mask the whole value, cut afterwards.
        self.field_redaction = redaction.model_copy(update={"max_field_chars": 0})
        # e.g. the deception canary header: following the AI-canary instruction must stay visible (#140)
        self.priority_headers = PRIORITY_HEADERS | {h.strip().lower() for h in priority_headers if h.strip()}
        # gate.capture_omit_fields (ADR-0011 S2). None without any: the capture is then exactly what it was before.
        names = list(omit_fields)
        self.minimiser = Minimiser(names) if names else None

    def body_capture(self, content_type: str | None) -> BodyCapture:
        """The capture for one request body; it follows the part that is not kept when fields have to be left out."""
        follow = None
        # A binary body is not shown at all, so there is nothing to follow it for.
        if self.minimiser is not None and classify_content_type(content_type) is not False:
            follow = partial(self.minimiser.follow, content_type)
        return BodyCapture(self.capture_body_bytes, self.capture_tail_chars, follow)

    def capture(self, ex: Exchange) -> HeaderCapture:
        """Capture the headers and mark the exchange when the capture is incomplete or the block is malformed."""
        cap = capture_headers(ex.raw_headers, priority=self.priority_headers, total=ex.header_lines)
        if cap.truncated:
            ex.tag("gate:headers_truncated")
            ex.labels["gate.header_count"] = str(cap.total)
            if cap.dropped:
                ex.labels["gate.headers_dropped"] = str(cap.dropped)
            if cap.clipped:
                ex.labels["gate.headers_clipped"] = str(cap.clipped)
        if cap.duplicated:
            ex.tag("gate:duplicate_header")
            ex.labels["gate.duplicate_headers"] = ",".join(cap.duplicated)
        return cap

    def decode_body(self, ex: Exchange, cap: HeaderCapture) -> DecodedBody:
        """Undo the request Content-Encoding on the captured prefix and say on the event that it was encoded."""
        body = decode_request_body(
            ex.body.prefix, cap.headers.get("content-encoding"), self.capture_body_bytes, ex.body.truncated
        )
        if body.status in ("identity", "empty"):
            return body
        known = [c for c in body.codings if c in _REQUEST_CODINGS]
        ex.labels["gate.request_encoding"] = ",".join(known) if len(known) == len(body.codings) else "unknown"
        if body.status == "decoded":
            # request_body is the inflated text; request_body_size stays the wire size
            ex.tag("gate:req_encoded")
            ex.labels["gate.request_body_decoded_bytes"] = str(len(body.data))
        elif body.status == "unknown":
            ex.tag("gate:req_encoding_unknown")  # br / zstd / compress / deeper stacks: body not inspectable
        else:
            ex.tag("gate:req_decode_failed")  # declared gzip/deflate but not a valid stream
        return body

    def _clip_field(self, text: str, where: str, cuts: dict[str, int]) -> str:
        """Cut an already masked value to the capture window; record how much was left out under ``where``."""
        out, omitted = clip_value(text, self.capture_field_chars, self.capture_tail_chars)
        if omitted:
            cuts[where] = max(cuts.get(where, 0), omitted)
        return out

    def _field(self, text: str | None, where: str, cuts: dict[str, int]) -> str | None:
        masked = redact_text(text, self.field_redaction)
        return None if masked is None else self._clip_field(masked, where, cuts)

    def path_for_log(self, ex: Exchange) -> str:
        """The path as the event shows it, quoted: whatever the visitor put into it, it stays on the line."""
        return repr(self._field(ex.path, "path", {}) or "")

    def _body_tail(
        self, ex: Exchange, content_type: str | None, body: DecodedBody, hits: Hits, cuts: dict[str, int]
    ) -> str | None:
        """The masked text of the body's last bytes (with a truncation marker in front), or None.

        Only for an unencoded textual body with something between the head and the tail: an encoded body (the tail
        of a gzip stream cannot be inflated) and binary data stay head-only. The tail is masked on its own, after
        its first partial token was dropped (:func:`trim_tail_start`), with the same settings as the head. With
        ``gate.capture_omit_fields`` a tail whose position in the body is unknown is not kept (a bare marker instead).
        """
        tail = ex.body.tail
        if not tail or body.status != "identity":
            return None
        kind = classify_content_type(content_type)
        if kind is False or (kind is None and not looks_textual(tail[:512])):
            return None
        decoded, skipped = decode_tail(tail)
        text, dropped = trim_tail_start(decoded, self.field_redaction.match_encoded)
        lead = dropped.encode("utf-8", "replace")
        if self.minimiser is not None:
            kept, scan = None, ex.body.gap_scan
            hits.steps = 0
            try:
                if scan is not None:
                    kept = scan.tail(tail[:skipped] + lead, text.encode("utf-8", "replace"), hits)
            except Exception:  # costs the tail, not the event
                log.exception("gate: the end of a request body is left out (gate.capture_omit_fields)")
            if kept is None:
                cuts["body"] = ex.body.gap + len(tail)
                return f"...[truncated {cuts['body']} bytes]"
            text = kept.decode("utf-8", "replace")
        left_out = ex.body.gap + skipped + len(lead)
        return f"...[truncated {left_out} bytes]...{redact_text(text, self.field_redaction) or ''}"

    def http_info(
        self, ex: Exchange, cap: HeaderCapture | None = None, body: DecodedBody | None = None
    ) -> HttpInfo:
        cap = cap or capture_headers(ex.raw_headers, priority=self.priority_headers, total=ex.header_lines)
        headers, order = cap.headers, cap.order
        content_type = headers.get("content-type")
        body_size = ex.body.size
        if not ex.body.complete:
            declared = headers.get("content-length", "")
            if declared.isdigit():
                body_size = max(body_size, int(declared))
        if body is None:
            body = decode_request_body(
                ex.body.prefix, headers.get("content-encoding"), self.capture_body_bytes, ex.body.truncated
            )
        # An unsupported coding stays opaque bytes: sniffing them could only produce garbage "text".
        text = body_text(body.data, body.truncated, content_type) if body.status != "unknown" else None
        # ADR-0011 S2: leave out the values of gate.capture_omit_fields, then mask, then cut. The raw values are still
        # needed below, to say which attack shapes and honey values were in what the event does not show.
        kept_headers, kept_query, kept_text = headers, ex.query, text
        omitted = Hits()
        if self.minimiser is not None:
            kept_headers = {}
            for k, v in headers.items():
                omitted.where = f"header:{k[:48]}"
                kept_headers[k] = self.minimiser.url(v, omitted)
            omitted.where = "query"
            kept_query = self.minimiser.url(ex.query, omitted)
            omitted.where = "body"
            if text:
                kept_body = self.minimiser.body(body.data, content_type, omitted)
                if kept_body != body.data:
                    kept_text = decode_prefix(kept_body, body.truncated)
        cuts: dict[str, int] = {}
        shown_headers = {
            k: self._clip_field(v, f"header:{k[:48]}", cuts)
            for k, v in redact_headers(kept_headers, self.field_redaction).items()
        }
        for k, n in cap.omitted.items():
            cuts[f"header:{k[:48]}"] = n
        shown_type = kept_headers.get("content-type")
        if shown_type is not None and len(shown_type) > MAX_CONTENT_TYPE_CHARS:
            shown_type = shown_headers["content-type"]
        shown_body = redact_text(kept_text, self.field_redaction) if kept_text else None
        shown_tail = self._body_tail(ex, content_type, body, omitted, cuts) if text else None
        if shown_body is not None and shown_tail is not None:
            shown_body += shown_tail
        if shown_body is not None and ex.body.gap:
            cuts.setdefault("body", ex.body.gap)
        shown_path = self._field(ex.path, "path", cuts) or ""
        shown_query = self._field(kept_query, "query", cuts) if ex.query else None
        self._mark_hidden(
            ex, shown_path, shown_query, shown_headers, text, shown_body, shown_tail, omitted.signals
        )
        self._mark_honey(ex, text, ex.body.tail if text and body.status == "identity" else b"")
        self._mark_credential(ex)
        if omitted:
            ex.tag("gate:fields_omitted")
            ex.labels[OMITTED_FIELDS_LABEL] = ",".join(sorted(omitted))[:512]
        if cuts:
            ex.tag("gate:truncated")
            ex.labels["gate.truncated"] = ",".join(f"{k}:{n}" for k, n in sorted(cuts.items()))[:512]
        return HttpInfo(
            method=ex.method,
            scheme=ex.scheme,
            host=shown_headers.get("host"),
            path=shown_path,
            query=shown_query,
            headers=shown_headers,
            header_order=order,
            user_agent=shown_headers.get("user-agent"),
            referrer=shown_headers.get("referer"),
            content_type=shown_type,
            request_body_size=body_size,
            request_body=shown_body,
            status=ex.status,
            response_size=ex.response_size,
            response_content_type=ex.response_content_type,
            duration_ms=ex.duration_ms,
            http_version=ex.http_version,
        )

    def _mark_honey(self, ex: Exchange, body: str | None, tail: bytes) -> None:
        """Label the honey values the raw request carries (#29): asset id, slot and place, never the value.

        Runs on the raw headers (all of them, the sensitive ones too), the raw query and the body text before they are
        masked: this is the one place where ``Authorization: Bearer <decoy key>`` can still be told from any other
        bearer token. Nothing to do (and no cost) while the policy lists no honey values.
        """
        scanner = self._honey() if self._honey is not None else None
        if not scanner:
            return
        tail_text = decode_tail(tail)[0] if tail else None
        label = honey_label.format_label(scanner.scan(ex.raw_headers, ex.query, body, tail_text))
        if label:
            ex.tag("gate:honey_ref")
            ex.labels[honey_label.HONEY_LABEL] = label

    def _mark_credential(self, ex: Exchange) -> None:
        """Label the credential of the raw request with a keyed reference, never the value (ADR-0009 S3).

        From the raw headers for the same reason as :meth:`_mark_honey`: in the event every credential is ``[REDACTED]``.
        """
        ref = self._credential_refs.of(ex.raw_headers) if self._credential_refs is not None else None
        if ref is not None:
            ex.labels[CREDENTIAL_LABEL] = ref

    @staticmethod
    def _mark_hidden(
        ex: Exchange,
        shown_path: str | None,
        shown_query: str | None,
        shown_headers: dict[str, str],
        body: str | None,
        shown_body: str | None,
        shown_tail: str | None = None,
        more: dict[str, set[str]] | None = None,
    ) -> None:
        """Label the attack shapes that masking or cutting hid from the server (ADR-0007 C; classes only).

        Each value is compared with what the event will carry; only a value that changed is scanned, and only
        classes absent from the shown value count, so a payload the detectors can still read is not reported twice.
        Raw header values are taken from the request itself: a Cookie / X-Api-Key value is replaced wholesale,
        and a header past the captured set is not in the event at all. ``more``: classes found on the way, by place.
        """
        hidden: dict[str, set[str]] = {where: set(classes) for where, classes in (more or {}).items()}

        def note(where: str, classes: set[str]) -> None:
            if classes:
                hidden.setdefault(where, set()).update(classes)

        note("path", payload_shapes.hidden_classes(ex.path, shown_path))
        note("query", payload_shapes.hidden_classes(ex.query or None, shown_query))
        # repeated lines are joined in the capture: compare the joined value
        joined: dict[str, list[bytes]] = {}
        for k, v in ex.raw_headers:
            joined.setdefault(header_name(k), []).append(v)
        budget = MAX_HIDDEN_HEADER_CHARS
        unread = (ex.header_lines or 0) > len(ex.raw_headers)
        for name, values in joined.items():
            raw_value = b", ".join(values).decode("latin-1")
            shown_value = shown_headers.get(name)
            if raw_value == shown_value:
                continue
            if budget <= 0:
                unread = True
                break
            if len(raw_value) > payload_shapes.MAX_SCAN_CHARS:
                # The end too: that is where a payload behind padding is, and the event shows nothing of such a value.
                head = payload_shapes.MAX_SCAN_CHARS - HIDDEN_TAIL_CHARS - 1
                raw_value = f"{raw_value[:head]}\x00{raw_value[-HIDDEN_TAIL_CHARS:]}"
                unread = True
            budget -= len(raw_value)
            note(f"header:{name[:48]}", payload_shapes.hidden_classes(raw_value, shown_value))
        if unread:  # "nothing hidden" and "not looked at" must differ for the analyst
            ex.tag("gate:hidden_scan_limit")
        note("body", payload_shapes.hidden_classes(body, shown_body))
        # The tail the server reads (audit #185) is no longer beyond the capture: only what it does not show is hidden.
        note("body_beyond", set(ex.body.beyond_classes) - payload_shapes.classify(shown_tail))
        label = payload_shapes.format_label(hidden)
        if label:
            ex.tag("gate:hidden_signals")
            ex.labels[payload_shapes.HIDDEN_SIGNALS_LABEL] = label

    def build(self, ex: Exchange) -> list[Event]:
        """One HTTP event per exchange, plus a DECEPTION event when a Mirage decoy was served."""
        ex.finish()
        cap = self.capture(ex)
        http = self.http_info(ex, cap, self.decode_body(ex, cap))
        source = _endpoint(ex.client_ip, ex.client_port)
        destination = _endpoint(ex.server_ip, ex.server_port)
        message = f"{ex.method} {http.path} -> {ex.status}"
        events = [
            Event(
                timestamp=ex.started_at,
                kind=EventKind.HTTP,
                dataset=DATASET_HTTP,
                sensor_id=self.sensor_id,
                message=message,
                source=source,
                destination=destination,
                http=http,
                tags=list(ex.tags),
                labels=dict(ex.labels),
            )
        ]
        if ex.decoy is not None:
            events.append(
                Event(
                    timestamp=ex.started_at,
                    kind=EventKind.DECEPTION,
                    dataset=DATASET_DECEPTION,
                    sensor_id=self.sensor_id,
                    message=f"decoy served: {ex.decoy.kind} {ex.decoy.path}",
                    source=source,
                    destination=destination,
                    http=http,
                    deception=DeceptionInfo(
                        asset_id=ex.decoy.asset_id,
                        asset_kind=ex.decoy.kind,
                        detail=f"gate served decoy route {ex.decoy.path!r} (status {ex.decoy.status_code})",
                    ),
                    tags=list(ex.tags),
                    labels=dict(ex.labels),
                )
            )
        return events
