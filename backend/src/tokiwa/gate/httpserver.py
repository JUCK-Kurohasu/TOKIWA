"""The HTTP parser of ``tokiwa gate run``: uvicorn's, with a limit on what it keeps of a request's headers.

uvicorn (httptools) collects the whole header block before it calls the application, without any limit. Everything the Gate
decides comes after that, so a 431 from the application alone cannot keep a client from filling the memory. Here the lines
over ``gate.max_request_header_bytes`` / ``gate.max_request_headers`` are counted and not kept. The application is told how
many there were (:data:`HEADER_TOTALS`) and answers as always: first whether the client is blocked or limited, then 431.

A client that goes on sending headers is not read to the end: past :func:`read_limit` the application is started with what is
there, and the connection is closed after its answer (which a client that is still sending may not get to see).

This builds on methods of uvicorn that are not documented as an interface (``on_header`` ...). If an update renames one, the
limit would silently stop working; ``tests/gate/test_gate_httpserver.py`` runs a real server to notice that.
"""

from __future__ import annotations

from collections import deque
from typing import Any

import httptools
from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol

# Key in the ASGI ``extensions``: {"lines": int, "bytes": int} of a request whose ``headers`` are not complete.
HEADER_TOTALS = "tokiwa.header_totals"
# What a line costs besides its name and value: ": " and the line end.
LINE_OVERHEAD = 4
# Lines looked at in a request that has more than gate.max_request_headers (it is never forwarded).
MAX_REFUSED_HEADER_LINES = 4096
# The last lines are kept as well: a proxy in front of the Gate usually adds the client's address at the end, and without it
# the request would be judged and recorded as one of the proxy's own.
TAIL_LINES = 16
MAX_TAIL_LINE_BYTES = 4096


def header_bytes(headers: list[tuple[bytes, bytes]]) -> int:
    """The size of a header block as it is sent, without the request line."""
    return sum(len(k) + len(v) for k, v in headers) + LINE_OVERHEAD * len(headers)


def kept_lines(max_lines: int) -> int:
    """Header lines kept of a request over ``max_lines``: one more than the limit at least, so it still shows."""
    return max(max_lines, MAX_REFUSED_HEADER_LINES) + 1


def read_limit(max_bytes: int) -> int:
    """Bytes read before a request without an end of its headers is answered. Well over the limit, so that a client that is
    just too big gets its answer on an intact connection."""
    return max(4 * max_bytes, 1024 * 1024)


def limited_protocol(max_bytes: int, max_lines: int) -> Any:
    """What to pass to ``uvicorn.run(http=...)``. A limit of 0 is off; without any it is uvicorn's own choice."""
    if max_bytes <= 0 and max_lines <= 0:
        return "auto"
    keep_lines = kept_lines(max_lines) if max_lines > 0 else None
    stop_at = read_limit(max_bytes) if max_bytes > 0 else None

    class LimitedHttpToolsProtocol(HttpToolsProtocol):
        _in_head = False
        _stopped = False
        _read = 0
        _lines = 0
        _bytes = 0

        def on_message_begin(self) -> None:
            super().on_message_begin()
            self._in_head = True
            self._read = self._lines = self._bytes = 0
            self._tail: deque[tuple[bytes, bytes]] = deque(maxlen=TAIL_LINES)

        def on_header(self, name: bytes, value: bytes) -> None:
            size = len(name) + len(value)
            self._lines += 1
            self._bytes += size + LINE_OVERHEAD
            if (max_bytes <= 0 or self._bytes <= max_bytes) and (
                keep_lines is None or self._lines <= keep_lines
            ):
                super().on_header(name, value)
            elif self._in_head and size <= MAX_TAIL_LINE_BYTES:  # else: a trailer, after the body
                self._tail.append((name.lower(), value))

        def _should_upgrade(self) -> bool:
            """A WebSocket request over a limit stays an HTTP request. Its handover would send the kept lines through a second
            parser and lose the totals, and the Gate would answer something else than 431."""
            if 0 < max_bytes < self._bytes or 0 < max_lines < self._lines:
                return False
            return super()._should_upgrade()

        def on_headers_complete(self) -> None:
            self._in_head = False
            if self._lines > len(self.headers):
                self.headers.extend(self._tail)
                self._tail.clear()
                extensions = self.scope.setdefault("extensions", {})
                extensions[HEADER_TOTALS] = {"lines": self._lines, "bytes": self._bytes}
            super().on_headers_complete()

        def data_received(self, data: bytes) -> None:
            if self._stopped:
                return
            super().data_received(data)
            if not self._in_head or stop_at is None:
                return
            self._read += len(data)
            if self._read > stop_at and not self.transport.is_closing():
                self._stop_reading()

        def _stop_reading(self) -> None:
            self._stopped = True
            # At least what was read; one line without an end was not counted above.
            self._bytes = max(self._bytes, self._read)
            self._lines = max(self._lines, len(self.headers) + 1)
            before = self.cycle
            try:
                self.on_headers_complete()
            except httptools.HttpParserError:  # it was the request target that had no end
                self.send_400_response("Invalid HTTP request received.")
                return
            if self.cycle is not None and self.cycle is not before:
                self.cycle.keep_alive = False

    return LimitedHttpToolsProtocol
